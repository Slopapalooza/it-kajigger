package admx

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Value is one change to the registry, below the hive of the setting's class.
type Value struct {
	Path   string
	Name   string
	Delete bool
	Type   string // sz | expand_sz | dword | qword | multi_sz; "" with Delete
	Data   any    // text; uint64 for dword; decimal text for qword; []string for multi_sz
}

// MarshalJSON writes the value as an entry of a registry part (agent protocol 16.7), without its mode.
func (v Value) MarshalJSON() ([]byte, error) {
	if v.Delete {
		return json.Marshal(struct {
			Path   string `json:"path"`
			Name   string `json:"name"`
			Action string `json:"action"`
		}{v.Path, v.Name, "delete"})
	}
	return json.Marshal(struct {
		Path   string `json:"path"`
		Name   string `json:"name"`
		Action string `json:"action"`
		Type   string `json:"type"`
		Data   any    `json:"data"`
	}{v.Path, v.Name, "set", v.Type, v.Data})
}

// NamedEntry is an entry of a list whose entries have a name and a value.
type NamedEntry struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// OptionError is an option a setting does not take as given.
type OptionError struct{ ID, Label, Msg string }

func (e *OptionError) Error() string {
	if e.Label != "" {
		return e.Label + ": " + e.Msg
	}
	return e.Msg
}

func (o *Option) refuse(format string, args ...any) error {
	return &OptionError{ID: o.ID, Label: strings.TrimRight(o.Label, ": "), Msg: fmt.Sprintf(format, args...)}
}

// Place is a registry value a setting writes. Always says that enabling the setting touches it whatever its options.
type Place struct {
	Key, Name string
	Always    bool
}

// Places lists the registry values a setting may write or delete. A list whose entries are named freely has the name
// "" (its key), and a numbered one its first name.
func (s *Setting) Places() []Place {
	var out []Place
	items := func(list []Item, always bool) {
		for _, it := range list {
			out = append(out, Place{it.Key, it.ValueName, always})
		}
	}
	if s.ValueName != "" {
		out = append(out, Place{s.Key, s.ValueName, true})
	}
	items(s.EnabledList, true)
	items(s.DisabledList, false)
	for i := range s.Options {
		o := &s.Options[i]
		name := o.ValueName
		if o.Kind == KindList {
			name = ""
			if o.Prefix != nil {
				name = *o.Prefix + "1"
			}
		}
		if name != "" || o.Kind == KindList { // a check box may set lists alone
			out = append(out, Place{o.Key, name, true})
		}
		items(o.TrueList, false)
		items(o.FalseList, false)
		for _, c := range o.Choices {
			items(c.List, false)
		}
	}
	return out
}

// NormalizeOptions checks the options given for an enabled setting and fills in the others from the template's
// defaults. Without a default a check box is off, a text and a list are empty, and a number or a choice is refused.
func (s *Setting) NormalizeOptions(given map[string]json.RawMessage) (map[string]any, error) {
	known := map[string]bool{}
	out := map[string]any{}
	for i := range s.Options {
		o := &s.Options[i]
		known[o.ID] = true
		raw := bytes.TrimSpace(given[o.ID])
		if len(raw) == 0 || string(raw) == "null" {
			raw = nil
		}
		v, err := o.normalize(raw)
		if err != nil {
			return nil, err
		}
		out[o.ID] = v
	}
	for id := range given {
		if !known[id] {
			return nil, &OptionError{ID: id, Msg: "the setting has no such option"}
		}
	}
	return out, nil
}

func (o *Option) normalize(raw json.RawMessage) (any, error) {
	switch o.Kind {
	case KindBoolean:
		b, _ := o.Default.(bool)
		if raw != nil && json.Unmarshal(raw, &b) != nil {
			return nil, o.refuse("must be true or false")
		}
		return b, nil
	case KindDecimal, KindLongDecimal:
		if raw == nil {
			if o.Default == nil {
				return nil, o.refuse("enter a number from %d to %d", o.min, o.max)
			}
			return o.Default, nil
		}
		// A long number is text, because JSON numbers lose precision; both forms are taken for both kinds.
		text := string(raw)
		if raw[0] == '"' && json.Unmarshal(raw, &text) != nil {
			text = ""
		}
		n, err := strconv.ParseUint(text, 10, 64)
		if err != nil || n < o.min || n > o.max {
			return nil, o.refuse("must be a whole number from %d to %d", o.min, o.max)
		}
		if o.Kind == KindLongDecimal {
			return strconv.FormatUint(n, 10), nil
		}
		return n, nil
	case KindText:
		text, _ := o.Default.(string)
		if raw != nil && json.Unmarshal(raw, &text) != nil {
			return nil, o.refuse("must be text")
		}
		if text == "" && o.Required {
			return nil, o.refuse("required")
		}
		if o.MaxLength > 0 && utf8.RuneCountInString(text) > o.MaxLength {
			return nil, o.refuse("at most %d characters", o.MaxLength)
		}
		return text, nil
	case KindMultiText:
		lines := []string{}
		if raw != nil && (json.Unmarshal(raw, &lines) != nil || lines == nil) {
			return nil, o.refuse("must be a list of texts")
		}
		if len(lines) == 0 && o.Required {
			return nil, o.refuse("required")
		}
		if o.MaxStrings > 0 && len(lines) > o.MaxStrings {
			return nil, o.refuse("at most %d lines", o.MaxStrings)
		}
		if slices.Contains(lines, "") {
			return nil, o.refuse("a line is empty")
		}
		return lines, nil
	case KindEnum:
		id, _ := o.Default.(string)
		if raw != nil && json.Unmarshal(raw, &id) != nil {
			return nil, o.refuse("must be the id of a choice")
		}
		if id == "" {
			return nil, o.refuse("choose a value")
		}
		if o.choice(id) == nil {
			return nil, o.refuse("%q is not one of its choices", id)
		}
		return id, nil
	case KindList:
		return o.normalizeList(raw)
	}
	return nil, o.refuse("unknown kind")
}

func (o *Option) normalizeList(raw json.RawMessage) (any, error) {
	var names []string
	var out any
	if o.Named {
		list := []NamedEntry{}
		if raw != nil {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if dec.Decode(&list) != nil || list == nil {
				return nil, o.refuse("must be a list of entries with name and value")
			}
		}
		for _, e := range list {
			names = append(names, e.Name)
		}
		out = list
	} else {
		list := []string{}
		if raw != nil && (json.Unmarshal(raw, &list) != nil || list == nil) {
			return nil, o.refuse("must be a list of texts")
		}
		names, out = list, list
	}
	seen := map[string]bool{}
	for _, n := range names {
		k := strings.ToLower(n)
		switch {
		case n == "":
			return nil, o.refuse("an entry is empty")
		case (o.Named || o.Prefix == nil) && utf8.RuneCountInString(n) > 255:
			return nil, o.refuse("each name is at most 255 characters")
		case seen[k]:
			return nil, o.refuse("%s is listed twice", n)
		}
		seen[k] = true
	}
	return out, nil
}

func (o *Option) choice(id string) *Choice {
	for i := range o.Choices {
		if o.Choices[i].ID == id {
			return &o.Choices[i]
		}
	}
	return nil
}

// changes collects registry values; a later one replaces an earlier one at the same place.
type changes []Value

func (c *changes) put(v Value) {
	for i := range *c {
		if strings.EqualFold((*c)[i].Path, v.Path) && strings.EqualFold((*c)[i].Name, v.Name) {
			(*c)[i] = v
			return
		}
	}
	*c = append(*c, v)
}

func (c *changes) has(path, name string) bool {
	for _, v := range *c {
		if strings.EqualFold(v.Path, path) && strings.EqualFold(v.Name, name) {
			return true
		}
	}
	return false
}

func (c *changes) data(path, name string, d Data) {
	if d.Delete {
		c.put(Value{Path: path, Name: name, Delete: true})
		return
	}
	c.put(Value{Path: path, Name: name, Type: d.Type, Data: d.Data})
}

func (c *changes) list(items []Item) {
	for _, it := range items {
		c.data(it.Key, it.ValueName, it.Value)
	}
}

// or is a value's data, or the one Group Policy uses when the template gives none.
func or(d *Data, def Data) Data {
	if d != nil {
		return *d
	}
	return def
}

var (
	one    = Data{Type: "dword", Data: uint64(1)}
	remove = Data{Delete: true}
)

// Values translates a choice into the registry values Group Policy would write or delete. options are the ones
// NormalizeOptions returned; Disabled takes none. One difference stays: where Group Policy empties a list's key first
// (every list that is not Additive, and every list of a Disabled setting), only this setting's own entries are listed.
// A setting that only fills a list therefore has no values when Disabled.
func (s *Setting) Values(enabled bool, options map[string]any) []Value {
	var c changes
	if !enabled {
		if s.ValueName != "" {
			c.data(s.Key, s.ValueName, or(s.DisabledValue, remove))
		}
		c.list(s.DisabledList)
		// A check box whose cleared state is defined gets that; every other value an option would write is deleted, except
		// one the setting itself sets when Disabled.
		for i := range s.Options {
			o := &s.Options[i]
			if o.Kind == KindBoolean {
				c.list(o.FalseList)
			}
			if o.Kind == KindList || o.ValueName == "" || c.has(o.Key, o.ValueName) {
				continue
			}
			if o.Kind == KindBoolean {
				c.data(o.Key, o.ValueName, or(o.FalseValue, remove))
			} else {
				c.data(o.Key, o.ValueName, remove)
			}
		}
		return c
	}
	if s.ValueName != "" {
		c.data(s.Key, s.ValueName, or(s.EnabledValue, one))
	}
	c.list(s.EnabledList)
	for i := range s.Options {
		o := &s.Options[i]
		v := options[o.ID]
		text := "sz"
		if o.Expandable {
			text = "expand_sz"
		}
		switch o.Kind {
		case KindBoolean:
			d, list := or(o.FalseValue, remove), o.FalseList
			if v == true {
				d, list = or(o.TrueValue, one), o.TrueList
			}
			if o.ValueName != "" {
				c.data(o.Key, o.ValueName, d)
			}
			c.list(list)
		case KindDecimal, KindLongDecimal:
			d := Data{Type: "dword", Data: v}
			if o.Kind == KindLongDecimal {
				d.Type = "qword"
			}
			if o.AsText {
				d = Data{Type: "sz", Data: fmt.Sprint(v)}
			}
			c.data(o.Key, o.ValueName, d)
		case KindText:
			c.data(o.Key, o.ValueName, Data{Type: text, Data: v})
		case KindMultiText:
			c.data(o.Key, o.ValueName, Data{Type: "multi_sz", Data: v})
		case KindEnum:
			id, _ := v.(string)
			if ch := o.choice(id); ch != nil {
				c.data(o.Key, o.ValueName, ch.Value)
				c.list(ch.List)
			}
		case KindList:
			switch list := v.(type) {
			case []NamedEntry:
				for _, e := range list {
					c.data(o.Key, e.Name, Data{Type: text, Data: e.Value})
				}
			case []string:
				for n, e := range list {
					name := e
					if o.Prefix != nil {
						name = *o.Prefix + strconv.Itoa(n+1)
					}
					c.data(o.Key, name, Data{Type: text, Data: e})
				}
			}
		}
	}
	return c
}
