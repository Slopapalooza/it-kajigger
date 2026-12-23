package rmm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime"
	"mime/multipart"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"

	"kajigger/internal/mail"
)

// Backup result rules. A backup notification (an email, a webhook payload, or an SNMP trap) becomes a set of named
// fields; a rule set decides from them whether the backup succeeded, warned, failed, or is still running, which job
// it is about, and its message. Each backup source preset has rule sets for the channels it supports, and a monitor
// can replace them with its own.

// backupRule tests one field. Ops: contains, not_contains, equals, matches (a regular expression, case-insensitive
// and multi-line), present, absent.
type backupRule struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

// backupRuleSet reads a result. Only must all match for the message to count (other notifications are ignored);
// then the first list with a matching rule gives the status, in the order failure, warning, running, success; and
// Otherwise is the status when none matches (warning, failed, or ignore).
type backupRuleSet struct {
	Only         []backupRule `json:"only,omitempty"`
	Failure      []backupRule `json:"failure"`
	Warning      []backupRule `json:"warning"`
	Running      []backupRule `json:"running,omitempty"`
	Success      []backupRule `json:"success"`
	Otherwise    string       `json:"otherwise"`
	JobField     string       `json:"job_field,omitempty"`     // fields separated by | : the first that is set
	JobPattern   string       `json:"job_pattern,omitempty"`   // optional; group 1 (or the whole match) is the job
	MessageField string       `json:"message_field,omitempty"` // fields separated by |
	// PartField and PartPattern read what tells jobs with one name apart: the task, plan, or computer the message names.
	// In PartField a comma joins fields that all count; the groups of PartPattern are joined as well. The job match does
	// not look at it. PartField null: not set, so the preset's counts while the job is read as in the preset.
	PartField   *string `json:"part_field,omitempty"`
	PartPattern string  `json:"part_pattern,omitempty"`
}

var backupRuleOps = map[string]bool{"contains": true, "not_contains": true, "equals": true, "matches": true, "present": true, "absent": true}

// backupInput is a notification's fields, keyed in lower case. "any" is all of its text.
type backupInput struct {
	fields map[string]string
	order  []string // keys in the order they arrived, for showing them
}

func newBackupInput() *backupInput { return &backupInput{fields: map[string]string{}} }

func (in *backupInput) set(k, v string) {
	k = strings.ToLower(strings.TrimSpace(k))
	if k == "" || len(in.fields) >= 500 {
		return
	}
	if _, ok := in.fields[k]; !ok {
		in.order = append(in.order, k)
	}
	in.fields[k] = v
}

// get returns the first non-empty field of a "a|b|c" list.
func (in *backupInput) get(field string) string {
	for _, f := range strings.Split(field, "|") {
		if v := in.fields[strings.ToLower(strings.TrimSpace(f))]; strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// Fields lists the fields (for the rule tester), long values trimmed.
func (in *backupInput) list() []map[string]string {
	out := make([]map[string]string, 0, len(in.order))
	for _, k := range in.order {
		if k == "any" {
			continue
		}
		out = append(out, map[string]string{"field": k, "value": trimRunes(in.fields[k], 300)})
	}
	return out
}

var (
	ruleRegexMu sync.Mutex
	ruleRegexes = map[string]*regexp.Regexp{}
)

// maxPattern is the longest rule pattern, in bytes. Rules are typed by people; a longer one is an error or abuse.
const maxPattern = 1000

// ruleRegex compiles (and caches) a rule's pattern, case-insensitive and multi-line. Compiling happens outside the
// lock, so a slow pattern never holds up other results.
func ruleRegex(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > maxPattern {
		return nil, fmt.Errorf("the pattern is longer than %d characters", maxPattern)
	}
	ruleRegexMu.Lock()
	re, ok := ruleRegexes[pattern]
	ruleRegexMu.Unlock()
	if ok {
		return re, nil
	}
	re, err := regexp.Compile("(?im)" + pattern)
	if err != nil {
		return nil, err
	}
	ruleRegexMu.Lock()
	defer ruleRegexMu.Unlock()
	if len(ruleRegexes) > 2000 {
		ruleRegexes = map[string]*regexp.Regexp{}
	}
	ruleRegexes[pattern] = re
	return re, nil
}

func (r backupRule) match(in *backupInput) bool {
	v := in.get(r.Field)
	switch r.Op {
	case "present":
		return strings.TrimSpace(v) != ""
	case "absent":
		return strings.TrimSpace(v) == ""
	case "equals":
		return strings.EqualFold(strings.TrimSpace(v), strings.TrimSpace(r.Value))
	case "not_contains":
		return !strings.Contains(strings.ToLower(v), strings.ToLower(r.Value))
	case "matches":
		re, err := ruleRegex(r.Value)
		return err == nil && re.MatchString(v)
	default: // contains
		return r.Value != "" && strings.Contains(strings.ToLower(v), strings.ToLower(r.Value))
	}
}

func (r backupRule) String() string {
	switch r.Op {
	case "present", "absent":
		return r.Field + " is " + r.Op
	}
	return fmt.Sprintf(`%s %s "%s"`, r.Field, strings.ReplaceAll(r.Op, "_", " "), r.Value)
}

// validate checks the rule set's operators and patterns.
func (rs *backupRuleSet) validate() error {
	lists := []struct {
		name  string
		rules []backupRule
	}{{"only", rs.Only}, {"failure", rs.Failure}, {"warning", rs.Warning}, {"running", rs.Running}, {"success", rs.Success}}
	n := 0
	for _, l := range lists {
		for _, r := range l.rules {
			n++
			if strings.TrimSpace(r.Field) == "" {
				return fmt.Errorf("a %s rule has no field", l.name)
			}
			if !backupRuleOps[r.Op] {
				return fmt.Errorf("a %s rule has an unknown test %q", l.name, r.Op)
			}
			if len(r.Field) > 200 || len(r.Value) > maxPattern {
				return fmt.Errorf("a %s rule's field is at most 200 characters and its value %d", l.name, maxPattern)
			}
			if r.Op == "matches" {
				if _, err := ruleRegex(r.Value); err != nil {
					return fmt.Errorf("the %s rule pattern %q is not a valid regular expression", l.name, r.Value)
				}
			}
			if (r.Op == "contains" || r.Op == "not_contains" || r.Op == "matches") && r.Value == "" {
				return fmt.Errorf("a %s rule on %s needs a value", l.name, r.Field)
			}
		}
	}
	if n > 100 {
		return fmt.Errorf("at most 100 rules")
	}
	switch rs.Otherwise {
	case "", "warning", "failed", "ignore":
	default:
		return fmt.Errorf("when no rule matches: warning, failed, or ignore")
	}
	if rs.JobPattern != "" {
		if _, err := ruleRegex(rs.JobPattern); err != nil {
			return fmt.Errorf("the job pattern is not a valid regular expression")
		}
	}
	if rs.PartPattern != "" {
		if _, err := ruleRegex(rs.PartPattern); err != nil {
			return fmt.Errorf("the pattern that tells jobs with one name apart is not a valid regular expression")
		}
	}
	if rs.PartField != nil && len(*rs.PartField) > 200 {
		return fmt.Errorf("the fields that tell jobs with one name apart are at most 200 characters")
	}
	return nil
}

// backupOutcome is what a rule set made of a notification.
type backupOutcome struct {
	Status  string `json:"status"` // success | warning | failed | running; "" when ignored
	Ignored bool   `json:"ignored"`
	Reason  string `json:"reason"` // which rule decided, in words
	Job     string `json:"job"`
	Part    string `json:"part"` // what tells the job apart from others with its name; "" when the message has nothing
	Message string `json:"message"`
	// Explicit is true when a rule (not Otherwise) gave the status.
	Explicit bool `json:"explicit"`
}

// unread says that no rule recognized the message, so it counts as a warning although it does not say how a backup went.
func (o *backupOutcome) unread() bool { return o.Status == "warning" && !o.Explicit }

func (rs *backupRuleSet) evaluate(in *backupInput) backupOutcome {
	out := backupOutcome{Job: rs.job(in), Part: rs.part(in), Message: trimRunes(strings.TrimSpace(firstLine(in.get(rs.MessageField))), 1000)}
	for _, r := range rs.Only {
		if !r.match(in) {
			out.Ignored, out.Reason = true, "Not a backup result: needs "+r.String()
			return out
		}
	}
	for _, l := range []struct {
		status string
		rules  []backupRule
	}{{"failed", rs.Failure}, {"warning", rs.Warning}, {"running", rs.Running}, {"success", rs.Success}} {
		for _, r := range l.rules {
			if r.match(in) {
				out.Status, out.Explicit, out.Reason = l.status, true, "Matched "+r.String()
				return out
			}
		}
	}
	switch rs.Otherwise {
	case "ignore":
		out.Ignored, out.Reason = true, "No rule matched, and unmatched messages are ignored"
	case "failed":
		out.Status, out.Reason = "failed", "No rule matched, so it counts as a failure"
	default:
		out.Status, out.Reason = "warning", "No rule matched, so it counts as a warning (result not recognized)"
	}
	return out
}

func (rs *backupRuleSet) job(in *backupInput) string {
	if rs.JobField == "" {
		return ""
	}
	v := in.get(rs.JobField)
	if rs.JobPattern != "" {
		re, err := ruleRegex(rs.JobPattern)
		if err != nil {
			return ""
		}
		m := re.FindStringSubmatch(v)
		switch {
		case m == nil:
			return ""
		case len(m) > 1 && m[1] != "":
			v = m[1]
		default:
			v = m[0]
		}
	}
	return trimRunes(strings.TrimSpace(firstLine(v)), 200)
}

// part is what tells the message's job apart from others with its name; "" when the message has nothing for it.
func (rs *backupRuleSet) part(in *backupInput) string {
	if rs.PartField == nil {
		return ""
	}
	var values []string
	for _, f := range strings.Split(*rs.PartField, ",") {
		if v := in.get(f); v != "" {
			if rs.PartPattern == "" {
				v = firstLine(v)
			}
			values = append(values, strings.TrimSpace(v))
		}
	}
	part := strings.Join(values, ", ")
	if rs.PartPattern != "" {
		re, err := ruleRegex(rs.PartPattern)
		if err != nil {
			return ""
		}
		m := re.FindStringSubmatch(part)
		if len(m) == 1 {
			part = m[0]
		} else {
			var groups []string
			for i := 1; i < len(m); i++ {
				if g := strings.TrimSpace(m[i]); g != "" {
					groups = append(groups, g)
				}
			}
			part = strings.Join(groups, " ")
		}
	}
	part = trimRunes(strings.TrimSpace(firstLine(part)), 200)
	if strings.EqualFold(part, rs.job(in)) {
		return ""
	}
	return part
}

// withPreset gives rules that were saved without a word on what tells jobs apart what the preset uses for it, as long
// as they read the job the way the preset does.
func (rs *backupRuleSet) withPreset(preset *backupRuleSet) *backupRuleSet {
	if rs == nil || preset == nil || rs.PartField != nil || rs.JobField != preset.JobField || rs.JobPattern != preset.JobPattern {
		return rs
	}
	c := *rs
	c.PartField, c.PartPattern = preset.PartField, preset.PartPattern
	return &c
}

// jobMatches compares a reported job with a monitor's job match: "" matches anything, * is a wildcard, and case is
// ignored.
func jobMatches(pattern, job string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return strings.EqualFold(pattern, strings.TrimSpace(job))
	}
	parts := strings.Split(pattern, "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	re, err := ruleRegex(`\A\s*` + strings.Join(parts, ".*") + `\s*\z`)
	return err == nil && re.MatchString(job)
}

// ---------------------------------------------------------------- inputs

// emailInput: subject, from, from_name, to (every recipient), body, and any.
func emailInput(in *mail.Inbound) *backupInput {
	b := newBackupInput()
	b.set("subject", in.Subject)
	b.set("from", in.From)
	b.set("from_name", in.FromName)
	b.set("to", strings.Join(in.Recipients(), ", "))
	b.set("body", trimRunes(in.Text, 50000))
	b.set("any", in.Subject+"\n"+trimRunes(in.Text, 50000))
	return b
}

// webhookInput reads a webhook body: JSON (nested keys joined with dots), a form, or plain text, plus the query
// string. "body" is the text as received. The common names status/result/outcome, job/job_name, and
// message/msg are copied to status, job, and message.
func webhookInput(contentType string, body []byte, query url.Values) *backupInput {
	b := newBackupInput()
	text := string(body)
	if !utf8.ValidString(text) {
		text = strings.ToValidUTF8(text, "")
	}
	b.set("body", trimRunes(text, 50000))
	mt, params, _ := mime.ParseMediaType(contentType)
	var values []string
	add := func(k, v string) {
		b.set(k, v)
		values = append(values, v)
	}
	parsed := false
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		var v any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			// Some senders (Synology) put raw control characters in strings.
			cleaned := strings.Map(func(r rune) rune {
				if r < 0x20 && r != '\n' && r != '\t' && r != '\r' {
					return -1
				}
				return r
			}, string(trimmed))
			cleaned = strings.NewReplacer("\r\n", `\n`, "\n", `\n`, "\r", `\n`, "\t", `\t`).Replace(cleaned)
			dec = json.NewDecoder(strings.NewReader(cleaned))
			dec.UseNumber()
			if dec.Decode(&v) == nil {
				flattenJSON("", v, add)
				parsed = true
			}
		} else {
			flattenJSON("", v, add)
			parsed = true
		}
	}
	if !parsed && mt != "multipart/form-data" && formLike.MatchString(strings.TrimSpace(text)) {
		mt = "application/x-www-form-urlencoded"
	}
	if !parsed {
		switch mt {
		case "application/x-www-form-urlencoded":
			if form, err := url.ParseQuery(text); err == nil {
				for _, k := range sortedKeys(form) {
					add(k, strings.Join(form[k], "\n"))
				}
				parsed = true
			}
		case "multipart/form-data":
			if r := multipart.NewReader(bytes.NewReader(body), params["boundary"]); r != nil {
				if form, err := r.ReadForm(1 << 20); err == nil {
					for _, k := range sortedKeys(form.Value) {
						add(k, strings.Join(form.Value[k], "\n"))
					}
					_ = form.RemoveAll()
					parsed = true
				}
			}
		}
	}
	for _, k := range sortedKeys(query) {
		if _, set := b.fields[strings.ToLower(k)]; !set {
			add(k, strings.Join(query[k], "\n"))
		}
	}
	alias := func(to string, from ...string) {
		if b.fields[to] != "" {
			return
		}
		for _, f := range from {
			if v := b.fields[f]; v != "" {
				b.set(to, v)
				return
			}
		}
	}
	alias("status", "result", "outcome", "state")
	alias("job", "job_name", "jobname")
	alias("message", "msg", "details")
	if parsed || len(values) > 0 {
		b.set("any", strings.Join(values, "\n"))
	} else {
		b.set("any", trimRunes(text, 50000))
	}
	return b
}

// formLike is a body that looks like form fields (a=1&b=2), for a webhook sent without a content type.
var formLike = regexp.MustCompile(`^[\w.\-\[\]%+]+=[^\s&]*(&[\w.\-\[\]%+]+=[^\s&]*)*$`)

func flattenJSON(prefix string, v any, add func(k, v string)) {
	// Real notifications nest a few levels; deeper input only builds ever longer keys.
	if strings.Count(prefix, ".") >= 32 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(t) {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			flattenJSON(key, t[k], add)
		}
	case []any:
		var scalars []string
		for i, e := range t {
			if i >= 50 {
				break
			}
			switch e.(type) {
			case map[string]any, []any:
				flattenJSON(prefix+"."+strconv.Itoa(i), e, add)
			default:
				scalars = append(scalars, jsonScalar(e))
			}
		}
		if len(scalars) > 0 && prefix != "" {
			add(prefix, strings.Join(scalars, ", "))
		}
	default:
		if prefix != "" {
			add(prefix, jsonScalar(t))
		}
	}
}

func jsonScalar(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

const (
	oidTrap   = "1.3.6.1.6.3.1.1.4.1.0" // snmpTrapOID.0 (SNMPv2c)
	oidUptime = "1.3.6.1.2.1.1.3.0"     // sysUpTime.0
)

// trapInput: trap (the trap OID), source (the sender's address), each variable by its OID without the leading dot,
// varbinds (all of them, "oid = value" per line), and any.
func trapInput(p *gosnmp.SnmpPacket, source string) *backupInput {
	b := newBackupInput()
	b.set("source", source)
	vars := p.Variables
	trap := ""
	if p.Version == gosnmp.Version1 {
		vars = p.SnmpTrap.Variables
		if len(vars) == 0 {
			vars = p.Variables
		}
		ent := strings.TrimPrefix(p.Enterprise, ".")
		if p.GenericTrap == 6 {
			trap = ent + ".0." + strconv.Itoa(p.SpecificTrap)
		} else {
			trap = "1.3.6.1.6.3.1.1.5." + strconv.Itoa(p.GenericTrap+1)
		}
	}
	var lines []string
	for _, v := range vars {
		name := strings.TrimPrefix(v.Name, ".")
		val := snmpValue(v)
		if name == oidTrap {
			trap = strings.TrimPrefix(val, ".")
			continue
		}
		if name == oidUptime {
			continue
		}
		b.set(name, val)
		lines = append(lines, name+" = "+val)
	}
	b.set("trap", trap)
	b.set("varbinds", strings.Join(lines, "\n"))
	b.set("any", strings.Join(lines, "\n"))
	b.order = append([]string{"trap"}, without(b.order, "trap")...)
	return b
}

func without(list []string, drop string) []string {
	out := list[:0:0]
	for _, s := range list {
		if s != drop {
			out = append(out, s)
		}
	}
	return out
}

func snmpValue(v gosnmp.SnmpPDU) string {
	switch t := v.Value.(type) {
	case nil:
		return ""
	case []byte:
		if utf8.Valid(t) && isPrintable(t) {
			return string(t)
		}
		return fmt.Sprintf("%x", t)
	case string:
		return t
	default:
		return fmt.Sprint(t)
	}
}

func isPrintable(b []byte) bool {
	for _, r := range string(b) {
		if !unicode.IsPrint(r) && !unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// textTrapInput builds a trap input from "oid = value" lines (for the rule tester).
func textTrapInput(text, source string) *backupInput {
	b := newBackupInput()
	b.set("source", source)
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimPrefix(strings.TrimSpace(k), "."), strings.TrimSpace(v)
		if k == oidTrap || strings.EqualFold(k, "trap") {
			b.set("trap", strings.TrimPrefix(v, "."))
			continue
		}
		if strings.EqualFold(k, "source") {
			if b.get("source") == "" {
				b.set("source", v)
			}
			continue
		}
		b.set(k, v)
		lines = append(lines, k+" = "+v)
	}
	b.set("varbinds", strings.Join(lines, "\n"))
	b.set("any", strings.Join(lines, "\n"))
	return b
}

// ---------------------------------------------------------------- helpers

func trimRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}

// parseLooseTime reads RFC 3339, "/Date(ms)/", or Unix seconds (as a string), and drops times far from now.
func parseLooseTime(s string, now time.Time) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var t time.Time
	if m := msDate.FindStringSubmatch(s); m != nil {
		ms, _ := strconv.ParseInt(m[1], 10, 64)
		t = time.UnixMilli(ms).UTC()
	} else if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 946684800 && n < 1<<35 {
		t = time.Unix(n, 0).UTC()
	} else if v, err := time.Parse(time.RFC3339, s); err == nil {
		t = v
	} else if v, err := time.Parse("2006-01-02 15:04:05", s); err == nil {
		t = v
	} else {
		return nil
	}
	if t.After(now.Add(24*time.Hour)) || t.Year() < 2000 {
		return nil
	}
	return &t
}
