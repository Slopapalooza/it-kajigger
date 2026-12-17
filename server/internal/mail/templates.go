package mail

// Editable email templates. Every email IT-Kajigger sends is rendered from one of the templates below. An
// administrator can change the subject and body under Administration > Email templates; the edited version is stored
// in the email_templates table, and deleting the row resets it to the default here.
//
// The syntax is deliberately small (a subset of Mustache):
//
//	{{name}}              the placeholder's value
//	{{#name}}…{{/name}}   the enclosed text only when the placeholder has a value
//	{{^name}}…{{/name}}   the enclosed text only when the placeholder is empty
//
// Templates are plain text. When a message also gets an HTML part (with the company logo), it is built from the
// rendered text with everything escaped (see html.go), so neither a template nor a placeholder value can inject markup.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
)

// Placeholder is one {{name}} a template can use.
type Placeholder struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Sample      string `json:"sample"` // used for the preview
}

// Template is one kind of email, with its default wording.
type Template struct {
	Key          string        `json:"key"`
	Name         string        `json:"name"`
	Group        string        `json:"group"`
	Description  string        `json:"description"` // when it is sent, and to whom
	Subject      string        `json:"default_subject"`
	Body         string        `json:"default_body"`
	Placeholders []Placeholder `json:"placeholders"` // not including the company placeholders every template has
	Required     []string      `json:"required"`     // placeholders the body must keep (the link the email exists for)
	ReplyMarker  bool          `json:"reply_marker"` // the reply line is put above the body
	TicketTag    bool          `json:"ticket_tag"`   // the subject must carry [#number]; it is added when missing
}

// Limits for edited templates.
const (
	MaxSubjectLen = 300
	MaxBodyLen    = 20000
)

// CompanyPlaceholders are available in every template.
var CompanyPlaceholders = []Placeholder{
	{"company_name", "Your company name (Administration › Settings › Company)", "Northwind IT"},
	{"company_phone", "Your support phone number", "+1 555 010 0199"},
	{"company_email", "Your support email address", "support@northwind.example"},
	{"company_website", "Your website", "northwind.example"},
}

const signatureNote = "Ticket email signature (Administration › Ticket email)"

var ticketPlaceholders = []Placeholder{
	{"ticket_number", "Ticket number", "1042"},
	{"ticket_tag", "Ticket number in brackets, which threads replies: [#1042]", "[#1042]"},
	{"ticket_subject", "Ticket subject", "Printer on the second floor jams"},
	{"client_name", "Client name", "Contoso Dental"},
	{"status", "Ticket status", "In progress"},
	{"priority", "Ticket priority", "High"},
}

func withTicket(extra ...Placeholder) []Placeholder {
	return append(append([]Placeholder{}, ticketPlaceholders...), extra...)
}

var (
	phSignature = Placeholder{"signature", signatureNote, "Northwind IT Support\n+1 555 010 0199"}
	phLink      = Placeholder{"ticket_link", "Link to the ticket in IT-Kajigger (technicians only)", "https://rmm.northwind.example/tickets/88"}
	phDetails   = Placeholder{"details", "Ticket description (shortened to 4,000 characters)", "Since this morning every second page jams. The display shows error 13.2."}
)

// Templates lists every email the server sends, in the order the templates page shows them.
var Templates = []Template{
	{
		Key: "ticket_created", Name: "New ticket acknowledgment", Group: "Tickets to clients",
		Description: "Sent to the requester when a ticket is opened, unless it came from an alert.",
		Subject:     "{{ticket_tag}} {{ticket_subject}}",
		Body: "Hello{{#requester_first_name}} {{requester_first_name}}{{/requester_first_name}},\n\n" +
			"We received your request and opened ticket #{{ticket_number}}: {{ticket_subject}}.\n" +
			"Reply to this email to add details. Please keep {{ticket_tag}} in the subject.{{#signature}}\n\n{{signature}}{{/signature}}",
		Placeholders: withTicket(Placeholder{"requester_first_name", "Requester's first name (empty when unknown)", "Dana"},
			Placeholder{"requester_name", "Requester's full name", "Dana Whitfield"}, phSignature),
		ReplyMarker: true, TicketTag: true,
	},
	{
		Key: "ticket_reply", Name: "Technician reply", Group: "Tickets to clients",
		Description: "A technician's public reply, sent to the requester with watchers copied.",
		Subject:     "Re: {{ticket_tag}} {{ticket_subject}}",
		Body: "{{reply}}\n\n{{author}}{{#resolved}}\n\nThis ticket is now resolved. If something still is not right, reply to this email and it opens again.{{/resolved}}" +
			"{{#signature}}\n\n{{signature}}{{/signature}}\n\nTicket #{{ticket_number}}: {{ticket_subject}}\nStatus: {{status}}",
		Placeholders: withTicket(Placeholder{"reply", "The reply text", "I replaced the pickup roller. Please try printing again and let me know."},
			Placeholder{"author", "Name of the technician who replied", "Sam Ortiz"},
			Placeholder{"resolved", "Set when the reply also resolved the ticket (and resolved emails are on)", "yes"},
			Placeholder{"requester_name", "Requester's full name", "Dana Whitfield"}, phSignature),
		ReplyMarker: true, TicketTag: true,
	},
	{
		Key: "ticket_resolved", Name: "Ticket resolved", Group: "Tickets to clients",
		Description: "Sent to the requester when a ticket is resolved without a reply that says so.",
		Subject:     "Resolved: {{ticket_tag}} {{ticket_subject}}",
		Body: "Ticket #{{ticket_number}}: {{ticket_subject}} is resolved.\n" +
			"If something still is not right, reply to this email and the ticket opens again.{{#signature}}\n\n{{signature}}{{/signature}}",
		Placeholders: withTicket(Placeholder{"requester_name", "Requester's full name", "Dana Whitfield"}, phSignature),
		ReplyMarker:  true, TicketTag: true,
	},
	{
		Key: "ticket_new_tech", Name: "New ticket", Group: "Tickets to technicians",
		Description: "Sent to the new-ticket list for tickets that come in by email, the portal, or the tray icon.",
		Subject:     "New ticket {{ticket_tag}} {{ticket_subject}}",
		Body: "New ticket #{{ticket_number}} from {{requester}} ({{client_name}}), priority {{priority}}:\n\n" +
			"{{ticket_subject}}\n\n{{details}}\n\nOpen it: {{ticket_link}}",
		Placeholders: withTicket(Placeholder{"requester", "Requester's name and email address", "Dana Whitfield <dana@contoso.example>"}, phDetails, phLink),
		TicketTag:    true,
	},
	{
		Key: "ticket_assigned", Name: "Ticket assigned", Group: "Tickets to technicians",
		Description: "Sent to a technician when someone else assigns a ticket to them.",
		Subject:     "Assigned to you: {{ticket_tag}} {{ticket_subject}}",
		Body: "{{assigned_by}} assigned ticket #{{ticket_number}} to you.\n\n{{ticket_subject}}\nClient: {{client_name}}\n" +
			"Priority: {{priority}}\nStatus: {{status}}\n\n{{details}}\n\nOpen it: {{ticket_link}}",
		Placeholders: withTicket(Placeholder{"assigned_by", "Who assigned it", "Alex Kim"}, phDetails, phLink),
		TicketTag:    true,
	},
	{
		Key: "ticket_client_reply", Name: "Client replied", Group: "Tickets to technicians",
		Description: "Sent to the assignee (or the new-ticket list) when the client replies by email or in the portal.",
		Subject:     "Client replied: {{ticket_tag}} {{ticket_subject}}",
		Body:        "{{from}} replied to ticket #{{ticket_number}} ({{ticket_subject}}):\n\n{{reply}}\n\nOpen it: {{ticket_link}}",
		Placeholders: withTicket(Placeholder{"from", "Who replied", "Dana Whitfield <dana@contoso.example>"},
			Placeholder{"reply", "The reply text (shortened to 6,000 characters)", "Still jamming, now on every page."}, phLink),
		TicketTag: true,
	},
	{
		Key: "ticket_sla_breach", Name: "SLA target missed", Group: "Tickets to technicians",
		Description: "Sent to the assignee (or the new-ticket list), copying the SLA's escalation list, when a target is missed.",
		Subject:     "SLA missed: {{ticket_tag}} {{ticket_subject}}",
		Body: "{{target}} target missed on ticket #{{ticket_number}} ({{client_name}}, {{priority}} priority, {{status}}).\n" +
			"It was due {{due}}.\n\n{{ticket_subject}}\n\nOpen it: {{ticket_link}}",
		Placeholders: withTicket(Placeholder{"target", "Which target was missed", "First response"},
			Placeholder{"due", "When it was due, in the company time zone", "Mon Dec 7, 14:00 EST"}, phLink),
		TicketTag: true,
	},
	{
		Key: "invoice", Name: "Invoice", Group: "Billing",
		Description: "Sent with the view-and-pay link when an invoice is sent, to the client's billing email or billing contacts.",
		Subject:     "Invoice {{invoice_number}} from {{company_name}}",
		Body: "Hello,\n\n{{company_name}} has sent you invoice {{invoice_number}} for {{amount_due}}, due {{due_date}}.\n\n" +
			"View and pay it online:\n{{invoice_link}}\n\nThank you,\n{{company_name}}\n",
		Placeholders: []Placeholder{
			{"invoice_number", "Invoice number", "INV-1187"},
			{"client_name", "Client name", "Contoso Dental"},
			{"amount_due", "Balance due, with currency", "USD 1,250.00"},
			{"invoice_total", "Invoice total, with currency", "USD 1,250.00"},
			{"due_date", "Due date", "December 31, 2026"},
			{"invoice_link", "Link to view and pay the invoice", "https://rmm.northwind.example/pay/Qm9vdHN0cmFw"},
		},
		Required: []string{"invoice_link"},
	},
	{
		Key: "quote", Name: "Quote", Group: "Billing",
		Description: "Sent with the link to view, accept, or decline a quote, to its contact or the client's billing email.",
		Subject:     "Quote {{quote_number}} from {{company_name}}: {{quote_title}}",
		Body: "Hello,\n\n{{company_name}} has sent you quote {{quote_number}}, {{quote_title}}, for {{quote_total}}." +
			"{{#valid_until}} It is valid until {{valid_until}}.{{/valid_until}}\n\n" +
			"View it, and accept or decline it online:\n{{quote_link}}\n\nThank you,\n{{company_name}}\n",
		Placeholders: []Placeholder{
			{"quote_number", "Quote number", "Q-0311"},
			{"quote_title", "Quote title", "Office network refresh"},
			{"client_name", "Client name", "Contoso Dental"},
			{"quote_total", "Quote total, with currency", "USD 8,940.00"},
			{"valid_until", "Expiration date (empty when the quote does not expire)", "January 15, 2027"},
			{"quote_link", "Link to view, accept, or decline the quote", "https://rmm.northwind.example/quote/Qm9vdHN0cmFw"},
		},
		Required: []string{"quote_link"},
	},
	{
		Key: "portal_invite", Name: "Portal invitation", Group: "Client portal",
		Description: "Sent when a technician invites a contact to the client portal. The link works once, for 48 hours.",
		Subject:     "Your access to {{portal_title}}",
		Body: "Hello {{first_name}},\n\nYou can now open and follow support requests for {{client_name}} online.\n" +
			"Sign in with this link (it works once, for 48 hours):\n\n{{link}}\n\nAfter that, ask for a new link on the sign-in page or set a password.\n",
		Placeholders: []Placeholder{
			{"first_name", "Contact's first name", "Dana"},
			{"contact_name", "Contact's full name", "Dana Whitfield"},
			{"client_name", "Client name", "Contoso Dental"},
			{"portal_title", "Portal title (Administration › Client portal), else \"our support portal\"", "Northwind IT support"},
			{"link", "One-time sign-in link", "https://rmm.northwind.example/portal/login?token=kjp_sample"},
		},
		Required: []string{"link"},
	},
	{
		Key: "portal_signin", Name: "Portal sign-in link", Group: "Client portal",
		Description: "Sent when a contact asks for a sign-in link on the portal sign-in page. The link works once, for 30 minutes.",
		Subject:     "Your sign-in link",
		Body: "Hello {{first_name}},\n\nSign in to {{portal_title}} with this link. It works once, for 30 minutes:\n\n{{link}}\n\n" +
			"If you did not ask for it, ignore this email.\n",
		Placeholders: []Placeholder{
			{"first_name", "Contact's first name", "Dana"},
			{"contact_name", "Contact's full name", "Dana Whitfield"},
			{"client_name", "Client name", "Contoso Dental"},
			{"portal_title", "Portal title (Administration › Client portal), else \"our support portal\"", "Northwind IT support"},
			{"link", "One-time sign-in link", "https://rmm.northwind.example/portal/login?token=kjp_sample"},
		},
		Required: []string{"link"},
	},
	{
		Key: "remote_guest_invite", Name: "Guest remote access invitation", Group: "Remote access",
		Description: "Sent when a technician makes a guest link for remote access and chooses to email it to the guest. The link works until it expires.",
		Subject:     "{{company_name}}: remote access to {{computer}}",
		Body: "Hello {{guest_name}},\n\n{{invited_by}} at {{company_name}} invited you to connect to {{computer}} with ITKJ Remote.\n" +
			"{{#message}}\n{{message}}\n{{/message}}\n" +
			"Open this link to get ITKJ Remote Viewer and start the session. It works until {{expires}}:\n\n{{link}}\n\n" +
			"The page is on {{host}}. If a link that claims to come from us points anywhere else, do not open it, and contact " +
			"{{company_name}}{{#company_phone}} at {{company_phone}}{{/company_phone}}.\n",
		Placeholders: []Placeholder{
			{"guest_name", "The guest's name", "Pat Smith"},
			{"invited_by", "The technician who made the link", "Dana Whitfield"},
			{"computer", "The computer's name as the guest sees it", "Front desk PC"},
			{"message", "The technician's message to the guest (may be empty)", "Please look at the label printer settings."},
			{"expires", "When the link expires", "December 18, 2026 at 3:00 PM UTC"},
			{"link", "The guest link", "https://rmm.northwind.example/guest/#sample"},
			{"host", "The host name the link points to", "rmm.northwind.example"},
		},
		Required: []string{"link"},
	},
	{
		Key: "remote_support_code", Name: "Remote support code", Group: "Remote access",
		Description: "Sent when a technician makes a remote support code and chooses to email it. The code works until it expires.",
		Subject:     "{{company_name}}: your remote support code",
		Body: "Hello {{person_name}},\n\n{{technician}} at {{company_name}} set up remote support for you. When you are at your " +
			"computer:\n\n1. Open {{page}} and download ITKJ Remote Support (Windows).\n2. Run it, and enter your name and this " +
			"code: {{code}}\n3. When {{technician}} connects, choose Accept.\n\nThe code works until {{expires}}.\n\n" +
			"The page is on {{host}}. If a message that claims to come from us points anywhere else, do not open it, and contact " +
			"{{company_name}}{{#company_phone}} at {{company_phone}}{{/company_phone}}.\n",
		Placeholders: []Placeholder{
			{"person_name", "Who the code is for (\"there\" when no name was given)", "Pat"},
			{"technician", "The technician who made the code", "Dana Whitfield"},
			{"code", "The support code, in groups of three digits", "482 913 507"},
			{"page", "The support page's address", "https://support.northwind.example/support/"},
			{"host", "The host name of the support page", "support.northwind.example"},
			{"expires", "When the code expires", "December 18, 2026 at 3:00 PM UTC"},
		},
		Required: []string{"code", "page"},
	},
	{
		Key: "alert", Name: "Alert notification", Group: "Alerts",
		Description: "Sent by email notification channels (Administration › Alert notifications) for alerts at or above the channel's severity.",
		Subject:     "[{{severity_upper}}] {{title}}{{#device}} on {{device}}{{/device}}",
		Body:        "{{message}}\n\n{{link}}",
		Placeholders: []Placeholder{
			{"severity", "Severity: info, warning, or critical", "critical"},
			{"severity_upper", "Severity in capitals", "CRITICAL"},
			{"title", "Alert title", "Disk almost full"},
			{"device", "Device name (empty for alerts that are not about a device)", "CONTOSO-FS01"},
			{"client_name", "Client name (empty when unknown)", "Contoso Dental"},
			{"message", "Alert details", "Drive C: has 2.1 GB free (3%)."},
			{"link", "Link to the device or alert in IT-Kajigger", "https://rmm.northwind.example/c/4/devices/57"},
		},
	},
}

// TemplateByKey returns the template definition for key.
func TemplateByKey(key string) (*Template, bool) {
	for i := range Templates {
		if Templates[i].Key == key {
			return &Templates[i], true
		}
	}
	return nil, false
}

// AllPlaceholders returns the template's own placeholders followed by the company ones.
func (t *Template) AllPlaceholders() []Placeholder {
	return append(append([]Placeholder{}, t.Placeholders...), CompanyPlaceholders...)
}

// SampleValues returns the sample value of every placeholder, for previews.
func (t *Template) SampleValues() map[string]string {
	v := map[string]string{}
	for _, p := range t.AllPlaceholders() {
		v[p.Name] = p.Sample
	}
	return v
}

// ---------------------------------------------------------------- parsing and rendering

var tagRe = regexp.MustCompile(`\{\{\s*([#^/]?)\s*([a-z][a-z0-9_]*)\s*\}\}`)

type tnode struct {
	kind  byte   // 't' text, 'v' value, '#' section shown when set, '^' section shown when empty
	text  string // the text, or the placeholder name
	inner []tnode
}

// parseTemplate parses s. Anything between braces that is not a valid tag is kept as text.
func parseTemplate(s string) ([]tnode, error) {
	type frame struct {
		name  string
		kind  byte
		nodes []tnode
	}
	stack := []frame{{}}
	pos := 0
	for _, l := range tagRe.FindAllStringSubmatchIndex(s, -1) {
		top := &stack[len(stack)-1]
		if l[0] > pos {
			top.nodes = append(top.nodes, tnode{kind: 't', text: s[pos:l[0]]})
		}
		op, name := s[l[2]:l[3]], s[l[4]:l[5]]
		switch op {
		case "":
			top.nodes = append(top.nodes, tnode{kind: 'v', text: name})
		case "#", "^":
			stack = append(stack, frame{name: name, kind: op[0]})
		case "/":
			if len(stack) == 1 {
				return nil, fmt.Errorf("{{/%s}} has no matching {{#%s}}", name, name)
			}
			if top.name != name {
				return nil, fmt.Errorf("{{/%s}} closes {{%c%s}}; close that one first", name, top.kind, top.name)
			}
			done := *top
			stack = stack[:len(stack)-1]
			parent := &stack[len(stack)-1]
			parent.nodes = append(parent.nodes, tnode{kind: done.kind, text: done.name, inner: done.nodes})
		}
		pos = l[1]
	}
	if len(stack) > 1 {
		top := stack[len(stack)-1]
		return nil, fmt.Errorf("{{%c%s}} is not closed with {{/%s}}", top.kind, top.name, top.name)
	}
	if pos < len(s) {
		stack[0].nodes = append(stack[0].nodes, tnode{kind: 't', text: s[pos:]})
	}
	return stack[0].nodes, nil
}

func renderNodes(b *strings.Builder, nodes []tnode, vars map[string]string) {
	for _, n := range nodes {
		switch n.kind {
		case 't':
			b.WriteString(n.text)
		case 'v':
			b.WriteString(vars[n.text])
		case '#':
			if strings.TrimSpace(vars[n.text]) != "" {
				renderNodes(b, n.inner, vars)
			}
		case '^':
			if strings.TrimSpace(vars[n.text]) == "" {
				renderNodes(b, n.inner, vars)
			}
		}
	}
}

func collectNames(nodes []tnode, into map[string]bool) {
	for _, n := range nodes {
		if n.kind != 't' {
			into[n.text] = true
		}
		collectNames(n.inner, into)
	}
}

// Render fills in a template. Unknown placeholders render empty.
func Render(tpl string, vars map[string]string) (string, error) {
	nodes, err := parseTemplate(tpl)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	renderNodes(&b, nodes, vars)
	return b.String(), nil
}

// Validate checks an edited subject and body: syntax, known placeholders only, length, and required placeholders.
func (t *Template) Validate(subject, body string) error {
	if strings.TrimSpace(subject) == "" {
		return errors.New("the subject is empty")
	}
	if strings.TrimSpace(body) == "" {
		return errors.New("the body is empty")
	}
	if len(subject) > MaxSubjectLen {
		return fmt.Errorf("the subject is longer than %d characters", MaxSubjectLen)
	}
	if len(body) > MaxBodyLen {
		return fmt.Errorf("the body is longer than %d characters", MaxBodyLen)
	}
	if strings.ContainsAny(subject, "\r\n") {
		return errors.New("the subject must be one line")
	}
	known := map[string]bool{}
	for _, p := range t.AllPlaceholders() {
		known[p.Name] = true
	}
	used := map[string]bool{} // placeholders that always print: top-level values, not inside a section
	for part, s := range map[string]string{"subject": subject, "body": body} {
		nodes, err := parseTemplate(s)
		if err != nil {
			return fmt.Errorf("in the %s: %w", part, err)
		}
		for _, n := range nodes {
			if n.kind == 'v' {
				used[n.text] = true
			}
		}
		names := map[string]bool{}
		collectNames(nodes, names)
		var unknown []string
		for n := range names {
			if !known[n] {
				unknown = append(unknown, "{{"+n+"}}")
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			return fmt.Errorf("the %s uses %s, which this email does not have", part, strings.Join(unknown, ", "))
		}
	}
	for _, r := range t.Required {
		if !used[r] {
			return fmt.Errorf("keep {{%s}}, outside any {{#...}} section: the email is useless without it", r)
		}
	}
	return nil
}

// Apply renders subject and body with vars and adds the parts the template cannot remove: the reply line on top of
// ticket email to clients, and the ticket tag in ticket subjects (both make replies reach the ticket).
func (t *Template) Apply(subject, body string, vars map[string]string) (string, string, error) {
	s, err := Render(subject, vars)
	if err != nil {
		return "", "", err
	}
	b, err := Render(body, vars)
	if err != nil {
		return "", "", err
	}
	s = strings.TrimSpace(oneLine(s))
	if t.TicketTag {
		// In front, so it is the first [#n] in the subject: a ticket subject may quote another ticket's tag, and
		// replies that lose their threading headers are matched on the first one.
		if tag := vars["ticket_tag"]; tag != "" && !strings.Contains(s, tag) {
			s = strings.TrimSpace(tag + " " + s)
		}
	}
	if t.ReplyMarker {
		b = ReplyMarker + "\n\n" + b
	}
	return s, b, nil
}

// ---------------------------------------------------------------- loading

// CompanyValues returns the company placeholders from the "company" setting. company_name falls back to
// "Your IT provider", which is what invoice and quote emails always said without a company name.
func CompanyValues(ctx context.Context, a *app.App) map[string]string {
	var c map[string]any
	_, _ = a.GetSetting(ctx, "company", &c)
	str := func(k string) string { s, _ := c[k].(string); return strings.TrimSpace(s) }
	v := map[string]string{"company_name": str("name"), "company_phone": str("phone"), "company_email": str("email"), "company_website": str("website")}
	if v["company_name"] == "" {
		v["company_name"] = "Your IT provider"
	}
	return v
}

// Stored returns the edited subject and body of a template, or ok=false when it uses the default.
func Stored(ctx context.Context, a *app.App, key string) (subject, body string, ok bool, err error) {
	err = a.DB.QueryRow(ctx, `select subject, body from email_templates where key = $1`, key).Scan(&subject, &body)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	return subject, body, err == nil, err
}

// RenderEmail renders the subject and plain-text body of one email, using the edited template when there is one.
// vars are the template's own placeholders; the company ones are added here. A broken edited template (which
// saving refuses, so only possible through the database) falls back to the default rather than not sending.
func RenderEmail(ctx context.Context, a *app.App, key string, vars map[string]string) (subject, body string, err error) {
	t, ok := TemplateByKey(key)
	if !ok {
		return "", "", fmt.Errorf("unknown email template %q", key)
	}
	all := CompanyValues(ctx, a)
	for k, v := range vars {
		all[k] = v
	}
	if s, b, ok, err := Stored(ctx, a, key); err != nil {
		slog.Warn("email template: load", "key", key, "err", err)
	} else if ok {
		// Validate again: a stored template that no longer passes (a required link lost by a database edit or an
		// older, looser check) is not sent.
		if err = t.Validate(s, b); err == nil {
			if subject, body, err = t.Apply(s, b, all); err == nil {
				return subject, body, nil
			}
		}
		slog.Warn("email template: edited version does not render; using the default", "key", key, "err", err)
	}
	return t.Apply(t.Subject, t.Body, all)
}
