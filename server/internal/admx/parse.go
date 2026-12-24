// Package admx reads Windows administrative templates: .admx files, which define Group Policy settings, and their .adml
// language files, which hold the words. It resolves names across files, searches the settings, and translates a choice
// (Enabled or Disabled, with its options) into the registry values Group Policy would write. It touches neither disk
// nor network.
package admx

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Data is what a template writes for a choice: a value of a registry type (sz, dword, qword), or the deletion of it.
type Data struct {
	Delete bool   `json:"delete,omitempty"`
	Type   string `json:"type,omitempty"`
	Data   any    `json:"data,omitempty"` // text for sz, uint64 for dword, decimal text for qword
}

// Item is one registry value of a list a choice writes (enabledList, valueList, and so on).
type Item struct {
	Key       string `json:"key"`
	ValueName string `json:"value_name"`
	Value     Data   `json:"value"`
}

// Choice is one entry of an enum option.
type Choice struct {
	ID    string `json:"id"` // stable across versions of the template: the name of its text
	Label string `json:"label"`
	Value Data   `json:"value"`
	List  []Item `json:"list,omitempty"`
}

// The kinds of options.
const (
	KindBoolean     = "boolean"
	KindDecimal     = "decimal"
	KindLongDecimal = "long_decimal"
	KindText        = "text"
	KindMultiText   = "multi_text"
	KindEnum        = "enum"
	KindList        = "list"
)

// Option is a value a technician fills in when a setting is Enabled.
type Option struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	Key       string `json:"key"`
	ValueName string `json:"value_name"`
	Required  bool   `json:"required"`
	// Default is the template's: true/false, a number, decimal text (long_decimal), text, or a choice's id; nil for none.
	Default any `json:"default"`

	// boolean: nil means 1 when checked, and delete when not.
	TrueValue  *Data  `json:"true_value,omitempty"`
	FalseValue *Data  `json:"false_value,omitempty"`
	TrueList   []Item `json:"true_list,omitempty"`
	FalseList  []Item `json:"false_list,omitempty"`

	// decimal and long_decimal: numbers for decimal, decimal text for long_decimal.
	Min    any  `json:"min,omitempty"`
	Max    any  `json:"max,omitempty"`
	AsText bool `json:"as_text,omitempty"`

	// text, multi_text, and list. 0 is no limit.
	MaxLength   int      `json:"max_length,omitempty"`
	MaxStrings  int      `json:"max_strings,omitempty"`
	Expandable  bool     `json:"expandable,omitempty"`
	Suggestions []string `json:"suggestions,omitempty"`

	// enum
	Choices []Choice `json:"choices,omitempty"`

	// list: each entry has a name and a value (Named), is numbered after Prefix, or (Prefix nil) is its own value name.
	// Additive lists keep entries other sources wrote; Group Policy clears the others first.
	Named    bool    `json:"named,omitempty"`
	Prefix   *string `json:"prefix,omitempty"`
	Additive bool    `json:"additive,omitempty"`

	min, max uint64
}

// Row is a line of a setting's form: a text of its own, or an option by its id.
type Row struct {
	Text   string `json:"text,omitempty"`
	Option string `json:"option,omitempty"`
}

// Setting is one Group Policy setting.
type Setting struct {
	Policy         string   `json:"policy"` // <target namespace>::<name>
	Title          string   `json:"title"`
	Class          string   `json:"class"`    // machine | user | both
	Category       string   `json:"category"` // "Windows Components > Windows Update"
	Explain        string   `json:"explain"`
	SupportedOn    string   `json:"supported_on"`
	NeedsExtension bool     `json:"needs_extension"` // a client-side extension of Group Policy applies it
	Key            string   `json:"key"`
	ValueName      string   `json:"value_name"` // "": the setting has no value of its own, only lists or options
	EnabledValue   *Data    `json:"enabled_value"`
	DisabledValue  *Data    `json:"disabled_value"`
	EnabledList    []Item   `json:"enabled_list"`
	DisabledList   []Item   `json:"disabled_list"`
	Options        []Option `json:"options"`
	Layout         []Row    `json:"layout"`

	category, supported string // references, resolved by Build
}

// Problem is a setting of a file that cannot be used, and why.
type Problem struct {
	Policy string `json:"policy"`
	Reason string `json:"reason"`
}

type category struct{ label, parent string }

// File is a parsed template with the words of one language.
type File struct {
	Namespace string
	Settings  []*Setting
	Problems  []Problem

	categories map[string]category // by <namespace>::<name>
	supported  map[string]string
}

// ---------------------------------------------------------------- the files' XML

type xNamespace struct {
	Prefix    string `xml:"prefix,attr"`
	Namespace string `xml:"namespace,attr"`
}

type xRef struct {
	Ref string `xml:"ref,attr"`
}

type xNumber struct {
	Value string `xml:"value,attr"`
}

type xValue struct {
	Delete      *struct{} `xml:"delete"`
	Decimal     *xNumber  `xml:"decimal"`
	LongDecimal *xNumber  `xml:"longDecimal"`
	String      *string   `xml:"string"`
}

type xList struct {
	DefaultKey string `xml:"defaultKey,attr"`
	Items      []struct {
		Key       string  `xml:"key,attr"`
		ValueName string  `xml:"valueName,attr"`
		Value     *xValue `xml:"value"`
	} `xml:"item"`
}

type xElement struct {
	XMLName         xml.Name
	ID              string  `xml:"id,attr"`
	Key             string  `xml:"key,attr"`
	ValueName       string  `xml:"valueName,attr"`
	Required        string  `xml:"required,attr"`
	ClientExtension string  `xml:"clientExtension,attr"`
	MinValue        string  `xml:"minValue,attr"`
	MaxValue        string  `xml:"maxValue,attr"`
	StoreAsText     string  `xml:"storeAsText,attr"`
	MaxLength       string  `xml:"maxLength,attr"`
	MaxStrings      string  `xml:"maxStrings,attr"`
	Expandable      string  `xml:"expandable,attr"`
	ValuePrefix     *string `xml:"valuePrefix,attr"`
	ExplicitValue   string  `xml:"explicitValue,attr"`
	Additive        string  `xml:"additive,attr"`
	TrueValue       *xValue `xml:"trueValue"`
	FalseValue      *xValue `xml:"falseValue"`
	TrueList        *xList  `xml:"trueList"`
	FalseList       *xList  `xml:"falseList"`
	Items           []struct {
		DisplayName string  `xml:"displayName,attr"`
		Value       *xValue `xml:"value"`
		ValueList   *xList  `xml:"valueList"`
	} `xml:"item"`
}

type xPolicy struct {
	Name            string  `xml:"name,attr"`
	Class           string  `xml:"class,attr"`
	DisplayName     string  `xml:"displayName,attr"`
	ExplainText     string  `xml:"explainText,attr"`
	Presentation    string  `xml:"presentation,attr"`
	Key             string  `xml:"key,attr"`
	ValueName       string  `xml:"valueName,attr"`
	ClientExtension string  `xml:"clientExtension,attr"`
	ParentCategory  xRef    `xml:"parentCategory"`
	SupportedOn     xRef    `xml:"supportedOn"`
	EnabledValue    *xValue `xml:"enabledValue"`
	DisabledValue   *xValue `xml:"disabledValue"`
	EnabledList     *xList  `xml:"enabledList"`
	DisabledList    *xList  `xml:"disabledList"`
	Elements        struct {
		List []xElement `xml:",any"`
	} `xml:"elements"`
}

type xDefinitions struct {
	XMLName   xml.Name     `xml:"policyDefinitions"`
	Target    xNamespace   `xml:"policyNamespaces>target"`
	Using     []xNamespace `xml:"policyNamespaces>using"`
	Supported []struct {
		Name        string `xml:"name,attr"`
		DisplayName string `xml:"displayName,attr"`
	} `xml:"supportedOn>definitions>definition"`
	Categories []struct {
		Name        string `xml:"name,attr"`
		DisplayName string `xml:"displayName,attr"`
		Parent      xRef   `xml:"parentCategory"`
	} `xml:"categories>category"`
	Policies []xPolicy `xml:"policies>policy"`
}

type xControl struct {
	XMLName        xml.Name
	RefID          string   `xml:"refId,attr"`
	DefaultValue   *string  `xml:"defaultValue,attr"`
	DefaultChecked string   `xml:"defaultChecked,attr"`
	DefaultItem    *string  `xml:"defaultItem,attr"`
	Text           string   `xml:",chardata"`
	Label          string   `xml:"label"`
	DefaultText    *string  `xml:"defaultValue"` // textBox
	DefaultEntry   *string  `xml:"default"`      // comboBox
	Suggestions    []string `xml:"suggestion"`
}

type xResources struct {
	XMLName xml.Name `xml:"policyDefinitionResources"`
	Strings []struct {
		ID   string `xml:"id,attr"`
		Text string `xml:",chardata"`
	} `xml:"resources>stringTable>string"`
	Presentations []struct {
		ID       string     `xml:"id,attr"`
		Controls []xControl `xml:",any"`
	} `xml:"resources>presentationTable>presentation"`
}

// decodeText turns a file into UTF-8: it may be UTF-8 or UTF-16, each with a byte order mark or without.
func decodeText(b []byte) ([]byte, error) {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(b, []byte{0xef, 0xbb, 0xbf}):
		return b[3:], nil
	case bytes.HasPrefix(b, []byte{0xff, 0xfe}):
		order, b = binary.LittleEndian, b[2:]
	case bytes.HasPrefix(b, []byte{0xfe, 0xff}):
		order, b = binary.BigEndian, b[2:]
	case bytes.HasPrefix(b, []byte{'<', 0}):
		order = binary.LittleEndian
	case bytes.HasPrefix(b, []byte{0, '<'}):
		order = binary.BigEndian
	default:
		return b, nil
	}
	if len(b)%2 != 0 {
		return nil, errors.New("the file ends in the middle of a character")
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = order.Uint16(b[2*i:])
	}
	return []byte(string(utf16.Decode(units))), nil
}

func decodeXML(b []byte, v any) error {
	text, err := decodeText(b)
	if err != nil {
		return err
	}
	dec := xml.NewDecoder(bytes.NewReader(text))
	// The text is UTF-8 by now, whatever the declaration says; other encodings are refused.
	dec.CharsetReader = func(charset string, in io.Reader) (io.Reader, error) {
		switch strings.ToLower(charset) {
		case "utf-8", "utf8", "utf-16", "utf16", "unicode", "utf-16le", "utf-16be", "us-ascii", "ascii":
			return in, nil
		}
		return nil, fmt.Errorf("the encoding %q is not supported; save the file as UTF-8", charset)
	}
	return dec.Decode(v)
}

// ---------------------------------------------------------------- parsing

// words looks up the texts of a language file.
type words struct {
	strings       map[string]string
	presentations map[string][]xControl
}

// refID is the id in a reference such as $(string.Name), "" when s is not one of that kind.
func refID(s, kind string) string {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(s, "$("+kind+"."); ok && strings.HasSuffix(rest, ")") {
		return strings.TrimSuffix(rest, ")")
	}
	return ""
}

// text resolves a string reference; text that is no reference stays as it is, and an unknown one is "".
func (w *words) text(s string) string {
	id := refID(s, "string")
	if id == "" {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(w.strings[id])
}

// line is text on one line.
func (w *words) line(s string) string { return oneLine(w.text(s)) }

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// Parse reads a template and its language file. adml may be nil: settings then show their internal names. A setting
// that cannot be used is left out and listed in Problems; an error means the file as a whole is not usable.
func Parse(admx, adml []byte) (*File, error) {
	var x xDefinitions
	if err := decodeXML(admx, &x); err != nil {
		return nil, fmt.Errorf("not a readable template: %w", err)
	}
	ns := strings.TrimSpace(x.Target.Namespace)
	if ns == "" {
		return nil, errors.New("the template names no target namespace")
	}
	if len(ns) > 200 || strings.Contains(ns, "::") {
		return nil, errors.New("the template's namespace is not usable")
	}
	w := &words{strings: map[string]string{}, presentations: map[string][]xControl{}}
	if adml != nil {
		var r xResources
		if err := decodeXML(adml, &r); err != nil {
			return nil, fmt.Errorf("its language file is not readable: %w", err)
		}
		for _, s := range r.Strings {
			w.strings[s.ID] = s.Text
		}
		for _, p := range r.Presentations {
			w.presentations[p.ID] = p.Controls
		}
	}
	prefixes := map[string]string{x.Target.Prefix: ns}
	for _, u := range x.Using {
		prefixes[u.Prefix] = strings.TrimSpace(u.Namespace)
	}
	// ref turns "windows:WindowsComponents" or "WindowsComponents" into <namespace>::<name>.
	ref := func(s string) string {
		s = strings.TrimSpace(s)
		if s == "" {
			return ""
		}
		if prefix, name, ok := strings.Cut(s, ":"); ok {
			return globalID(prefixes[prefix], name)
		}
		return globalID(ns, s)
	}
	f := &File{Namespace: ns, categories: map[string]category{}, supported: map[string]string{}}
	for _, c := range x.Categories {
		label := w.line(c.DisplayName)
		if label == "" {
			label = c.Name
		}
		f.categories[globalID(ns, c.Name)] = category{label: label, parent: ref(c.Parent.Ref)}
	}
	for _, d := range x.Supported {
		f.supported[globalID(ns, d.Name)] = w.line(d.DisplayName)
	}
	seen := map[string]bool{}
	for i := range x.Policies {
		p := &x.Policies[i]
		s, err := parsePolicy(p, ns, w)
		if err == nil && seen[strings.ToLower(p.Name)] {
			err = errors.New("the template defines it twice")
		}
		if err != nil {
			f.Problems = append(f.Problems, Problem{Policy: p.Name, Reason: err.Error()})
			continue
		}
		seen[strings.ToLower(p.Name)] = true
		s.category, s.supported = ref(p.ParentCategory.Ref), ref(p.SupportedOn.Ref)
		f.Settings = append(f.Settings, s)
	}
	return f, nil
}

func globalID(ns, name string) string { return strings.ToLower(ns + "::" + strings.TrimSpace(name)) }

// cleanKey cleans a registry key as templates write it.
func cleanKey(s string) string { return strings.Trim(strings.TrimSpace(s), `\`) }

func isTrue(s string) bool { return s == "true" || s == "1" }

func parsePolicy(p *xPolicy, ns string, w *words) (*Setting, error) {
	if p.Name == "" {
		return nil, errors.New("it has no name")
	}
	s := &Setting{Policy: ns + "::" + p.Name, Title: w.line(p.DisplayName), Explain: strings.ReplaceAll(w.text(p.ExplainText), "\r\n", "\n"),
		Key: cleanKey(p.Key), ValueName: p.ValueName, NeedsExtension: p.ClientExtension != "", EnabledList: []Item{}, DisabledList: []Item{},
		Options: []Option{}, Layout: []Row{}}
	if s.Title == "" {
		s.Title = p.Name
	}
	switch strings.ToLower(p.Class) {
	case "machine", "user", "both":
		s.Class = strings.ToLower(p.Class)
	default:
		return nil, fmt.Errorf("its class %q is unknown", p.Class)
	}
	if s.Key == "" {
		return nil, errors.New("it names no registry key")
	}
	var err error
	if s.EnabledValue, err = parseData(p.EnabledValue); err != nil {
		return nil, err
	}
	if s.DisabledValue, err = parseData(p.DisabledValue); err != nil {
		return nil, err
	}
	if s.EnabledList, err = parseList(p.EnabledList, s.Key); err != nil {
		return nil, err
	}
	if s.DisabledList, err = parseList(p.DisabledList, s.Key); err != nil {
		return nil, err
	}
	ids := map[string]int{}
	for i := range p.Elements.List {
		x := &p.Elements.List[i]
		o, err := parseOption(x, s.Key, w)
		if err != nil {
			return nil, fmt.Errorf("option %q: %w", x.ID, err)
		}
		if _, dup := ids[o.ID]; dup || o.ID == "" {
			return nil, fmt.Errorf("option %q: its id is missing or used twice", x.ID)
		}
		if x.ClientExtension != "" {
			s.NeedsExtension = true
		}
		ids[o.ID] = len(s.Options)
		s.Options = append(s.Options, *o)
	}
	if s.ValueName == "" && len(s.EnabledList) == 0 && len(s.DisabledList) == 0 && len(s.Options) == 0 {
		return nil, errors.New("it sets no registry value")
	}
	placed := map[string]bool{}
	for _, c := range w.presentations[refID(p.Presentation, "presentation")] {
		if c.XMLName.Local == "text" {
			if t := oneLine(c.Text); t != "" {
				s.Layout = append(s.Layout, Row{Text: t})
			}
			continue
		}
		i, ok := ids[c.RefID]
		if !ok || placed[c.RefID] {
			continue
		}
		placed[c.RefID] = true
		applyControl(&s.Options[i], &c)
		s.Layout = append(s.Layout, Row{Option: c.RefID})
	}
	for i := range s.Options {
		o := &s.Options[i]
		if !placed[o.ID] {
			s.Layout = append(s.Layout, Row{Option: o.ID})
		}
		if o.Label == "" && len(s.Options) > 1 {
			o.Label = o.ValueName
		}
	}
	return s, nil
}

func parseData(x *xValue) (*Data, error) {
	switch {
	case x == nil:
		return nil, nil
	case x.Delete != nil:
		return &Data{Delete: true}, nil
	case x.Decimal != nil:
		n, err := strconv.ParseUint(strings.TrimSpace(x.Decimal.Value), 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%q is not a number a REG_DWORD holds", x.Decimal.Value)
		}
		return &Data{Type: "dword", Data: n}, nil
	case x.LongDecimal != nil:
		n, err := strconv.ParseUint(strings.TrimSpace(x.LongDecimal.Value), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%q is not a number a REG_QWORD holds", x.LongDecimal.Value)
		}
		return &Data{Type: "qword", Data: strconv.FormatUint(n, 10)}, nil
	case x.String != nil:
		return &Data{Type: "sz", Data: *x.String}, nil
	}
	return nil, errors.New("it names a value without its data")
}

func parseList(x *xList, key string) ([]Item, error) {
	out := []Item{}
	if x == nil {
		return out, nil
	}
	if k := cleanKey(x.DefaultKey); k != "" {
		key = k
	}
	for _, it := range x.Items {
		d, err := parseData(it.Value)
		if err != nil {
			return nil, err
		}
		if d == nil {
			return nil, errors.New("it names a value without its data")
		}
		item := Item{Key: key, ValueName: it.ValueName, Value: *d}
		if k := cleanKey(it.Key); k != "" {
			item.Key = k
		}
		out = append(out, item)
	}
	return out, nil
}

// uintAttr reads a whole-number attribute, with its default when it is absent.
func uintAttr(s string, def uint64, bits int) (uint64, error) {
	if s = strings.TrimSpace(s); s == "" {
		return def, nil
	}
	n, err := strconv.ParseUint(s, 10, bits)
	if err != nil {
		return 0, fmt.Errorf("%q is not a whole number", s)
	}
	return n, nil
}

func parseOption(x *xElement, key string, w *words) (*Option, error) {
	o := &Option{ID: x.ID, Key: key, ValueName: x.ValueName, Required: isTrue(x.Required)}
	if k := cleanKey(x.Key); k != "" {
		o.Key = k
	}
	var err error
	number := func(kind string, bits int) error {
		o.Kind, o.AsText = kind, isTrue(x.StoreAsText)
		if o.min, err = uintAttr(x.MinValue, 0, bits); err != nil {
			return err
		}
		// The schema's default for a missing maxValue.
		if o.max, err = uintAttr(x.MaxValue, 9999, bits); err != nil {
			return err
		}
		o.Min, o.Max = any(o.min), any(o.max)
		if kind == KindLongDecimal {
			o.Min, o.Max = strconv.FormatUint(o.min, 10), strconv.FormatUint(o.max, 10)
		}
		return nil
	}
	switch x.XMLName.Local {
	case "boolean":
		o.Kind = KindBoolean
		if o.TrueValue, err = parseData(x.TrueValue); err != nil {
			return nil, err
		}
		if o.FalseValue, err = parseData(x.FalseValue); err != nil {
			return nil, err
		}
		if o.TrueList, err = parseList(x.TrueList, o.Key); err != nil {
			return nil, err
		}
		if o.FalseList, err = parseList(x.FalseList, o.Key); err != nil {
			return nil, err
		}
	case "decimal":
		if err := number(KindDecimal, 32); err != nil {
			return nil, err
		}
	case "longDecimal":
		if err := number(KindLongDecimal, 64); err != nil {
			return nil, err
		}
	case "text", "multiText":
		o.Kind, o.Expandable = KindText, isTrue(x.Expandable)
		def := uint64(1023) // the schema's default
		if x.XMLName.Local == "multiText" {
			o.Kind, o.Expandable, def = KindMultiText, false, 0
		}
		n, err := uintAttr(x.MaxLength, def, 31)
		if err != nil {
			return nil, err
		}
		if o.Kind == KindText {
			o.MaxLength = int(n)
		}
		if n, err = uintAttr(x.MaxStrings, 0, 31); err != nil {
			return nil, err
		}
		o.MaxStrings = int(n)
	case "enum":
		o.Kind = KindEnum
		used := map[string]bool{}
		for _, it := range x.Items {
			d, err := parseData(it.Value)
			if err != nil {
				return nil, err
			}
			if d == nil {
				return nil, errors.New("a choice has no value")
			}
			list, err := parseList(it.ValueList, o.Key)
			if err != nil {
				return nil, err
			}
			c := Choice{ID: refID(it.DisplayName, "string"), Label: w.line(it.DisplayName), Value: *d, List: list}
			if c.ID == "" {
				c.ID = c.Label
			}
			if c.Label == "" {
				c.Label = c.ID
			}
			for base, n := c.ID, 2; used[c.ID]; n++ {
				c.ID = fmt.Sprintf("%s#%d", base, n)
			}
			used[c.ID] = true
			o.Choices = append(o.Choices, c)
		}
		if len(o.Choices) == 0 {
			return nil, errors.New("it has no choices")
		}
	case "list":
		o.Kind, o.Expandable = KindList, isTrue(x.Expandable)
		o.Named, o.Additive = isTrue(x.ExplicitValue), isTrue(x.Additive)
		if !o.Named {
			o.Prefix = x.ValuePrefix
		}
	default:
		return nil, fmt.Errorf("the kind %q is unknown", x.XMLName.Local)
	}
	if o.ValueName == "" && o.Kind != KindList && (o.Kind != KindBoolean || len(o.TrueList)+len(o.FalseList) == 0) {
		return nil, errors.New("it names no registry value")
	}
	return o, nil
}

// applyControl takes an option's label and default from its control in the language file.
func applyControl(o *Option, c *xControl) {
	o.Label = oneLine(c.Text)
	if o.Label == "" {
		o.Label = oneLine(c.Label)
	}
	for _, s := range c.Suggestions {
		if s = strings.TrimSpace(s); s != "" {
			o.Suggestions = append(o.Suggestions, s)
		}
	}
	switch o.Kind {
	case KindBoolean:
		o.Default = isTrue(strings.ToLower(c.DefaultChecked))
	case KindDecimal, KindLongDecimal:
		n := uint64(1) // the schema's default
		if c.DefaultValue != nil {
			var err error
			if n, err = strconv.ParseUint(strings.TrimSpace(*c.DefaultValue), 10, 64); err != nil {
				return
			}
		}
		if n < o.min || n > o.max {
			return
		}
		o.Default = any(n)
		if o.Kind == KindLongDecimal {
			o.Default = strconv.FormatUint(n, 10)
		}
	case KindText:
		for _, d := range []*string{c.DefaultText, c.DefaultEntry, c.DefaultValue} {
			if d != nil && strings.TrimSpace(*d) != "" {
				o.Default = strings.TrimSpace(*d)
				break
			}
		}
	case KindEnum:
		if c.DefaultItem != nil {
			if i, err := strconv.Atoi(strings.TrimSpace(*c.DefaultItem)); err == nil && i >= 0 && i < len(o.Choices) {
				o.Default = o.Choices[i].ID
			}
		}
	}
}
