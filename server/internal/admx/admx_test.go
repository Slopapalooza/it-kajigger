package admx

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

// The templates in testdata are made up for these tests. cases.json holds choices and the registry values they mean,
// and settings.json the settings as the API returns them; the web tests check the same cases against both, because the
// editor shows the values before anything is saved.
var update = flag.Bool("update", false, "write testdata/settings.json again")

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parse(t *testing.T, base string) *File {
	t.Helper()
	f, err := Parse(read(t, base+".admx"), read(t, base+".adml"))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func asJSON(t *testing.T, v any) any {
	t.Helper()
	b, ok := v.([]byte)
	if !ok {
		var err error
		if b, err = json.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCases(t *testing.T) {
	c := Build([]*File{parse(t, "tools"), parse(t, "base")})
	var cases []struct {
		Name       string
		Policy     string
		Enabled    bool
		Options    map[string]json.RawMessage
		Normalized json.RawMessage
		Values     json.RawMessage
		Error      *struct{ Option, Message string }
	}
	if err := json.Unmarshal(read(t, "cases.json"), &cases); err != nil {
		t.Fatal(err)
	}
	settings := map[string]*Setting{}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			s := c.Get(tc.Policy)
			if s == nil {
				t.Fatalf("no setting %s", tc.Policy)
			}
			settings[tc.Policy] = s
			var options map[string]any
			if tc.Enabled {
				var err error
				options, err = s.NormalizeOptions(tc.Options)
				if tc.Error != nil {
					var oe *OptionError
					if !errors.As(err, &oe) || oe.ID != tc.Error.Option || oe.Msg != tc.Error.Message {
						t.Fatalf("got error %v, want %+v", err, tc.Error)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.Normalized != nil {
				if got, want := asJSON(t, options), asJSON(t, []byte(tc.Normalized)); !reflect.DeepEqual(got, want) {
					t.Errorf("options %v, want %v", got, want)
				}
			}
			values := s.Values(tc.Enabled, options)
			if values == nil {
				values = []Value{}
			}
			if got, want := asJSON(t, values), asJSON(t, []byte(tc.Values)); !reflect.DeepEqual(got, want) {
				b, _ := json.MarshalIndent(values, "", "  ")
				t.Errorf("got %s", b)
			}
		})
	}
	b, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile("testdata/settings.json", append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(asJSON(t, b), asJSON(t, read(t, "settings.json"))) {
		t.Error("testdata/settings.json is out of date: run go test ./internal/admx -update")
	}
}

func TestParse(t *testing.T) {
	f := parse(t, "tools")
	if f.Namespace != "Example.Policies.Tools" || len(f.Settings) != 6 {
		t.Fatalf("namespace %q, %d settings", f.Namespace, len(f.Settings))
	}
	if len(f.Problems) != 2 || f.Problems[0].Policy != "Broken" || !strings.Contains(f.Problems[0].Reason, "REG_DWORD") ||
		f.Problems[1].Policy != "Empty" {
		t.Errorf("problems %+v", f.Problems)
	}
	c := Build([]*File{f, parse(t, "base")})
	s := c.Get("example.policies.tools::everything")
	if s == nil {
		t.Fatal("names are not matched without case")
	}
	if s.Title != "Set up the editor" || s.Class != "machine" || s.Category != "Example Software > Tools > Editor" ||
		s.SupportedOn != "At least Example 1.0" || s.Explain != "Sets up the editor for a workplace." {
		t.Errorf("setting %+v", s)
	}
	if s.Layout[0].Text != "These settings apply to new documents." || s.Layout[1].Option != "Plain" {
		t.Errorf("layout %+v", s.Layout)
	}
	// An option its presentation leaves out is still shown, last.
	if last := s.Layout[len(s.Layout)-1]; last.Option != "Bare" {
		t.Errorf("last row %+v", last)
	}
	labels := map[string]string{}
	for _, o := range s.Options {
		labels[o.ID] = o.Label
	}
	if labels["Minutes"] != "Minutes between saves:" || labels["Server"] != "Server:" || labels["Folder"] != "Folder" {
		t.Errorf("labels %v", labels)
	}
	if e := c.Get("Example.Policies.Tools::Extension"); !e.NeedsExtension || e.Category != "" {
		t.Errorf("extension %+v", e)
	}
	// Without its base file, a setting keeps the part of its category path that is known.
	if s := Build([]*File{f}).Get("Example.Policies.Tools::Everything"); s.Category != "Editor" || s.SupportedOn != "" {
		t.Errorf("category %q, supported on %q", s.Category, s.SupportedOn)
	}
	// Without a language file, settings show their internal names.
	bare, err := Parse(read(t, "tools.admx"), nil)
	if err != nil || bare.Settings[0].Title != "Simple" {
		t.Errorf("without a language file: %v", err)
	}
}

func TestEncodings(t *testing.T) {
	admx, adml := string(read(t, "tools.admx")), read(t, "tools.adml")
	want := parse(t, "tools")
	utf16Of := func(order binary.AppendByteOrder, bom bool, s string) []byte {
		var out []byte
		if bom {
			out = order.AppendUint16(out, 0xfeff)
		}
		for _, u := range utf16.Encode([]rune(s)) {
			out = order.AppendUint16(out, u)
		}
		return out
	}
	declared := strings.Replace(admx, `encoding="utf-8"`, `encoding="utf-16"`, 1)
	for name, b := range map[string][]byte{
		"UTF-8 with a mark":        append([]byte{0xef, 0xbb, 0xbf}, admx...),
		"UTF-16 little-endian":     utf16Of(binary.LittleEndian, true, declared),
		"UTF-16 big-endian":        utf16Of(binary.BigEndian, true, declared),
		"UTF-16 without a mark":    utf16Of(binary.LittleEndian, false, declared),
		"UTF-16 declared as UTF-8": utf16Of(binary.LittleEndian, true, admx),
	} {
		f, err := Parse(b, adml)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if !reflect.DeepEqual(f, want) {
			t.Errorf("%s: parsed differently", name)
		}
	}
	for name, b := range map[string]string{
		"empty":            "",
		"not XML":          "hello",
		"another document": "<html></html>",
		"a language file":  string(adml),
		"cut off":          admx[:len(admx)/2],
		"other encoding":   strings.Replace(admx, "utf-8", "windows-1252", 1),
		"no namespace":     strings.Replace(admx, "Example.Policies.Tools", "", 1),
	} {
		if _, err := Parse([]byte(b), adml); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Parse([]byte(admx), []byte(admx)); err == nil {
		t.Error("a template passed as its own language file was taken")
	}
}

func TestSearch(t *testing.T) {
	c := Build([]*File{parse(t, "tools"), parse(t, "base")})
	names := func(q Query) (string, int, []Branch) {
		if q.Limit == 0 {
			q.Limit = 50
		}
		list, total, branches := c.Search(q)
		var out []string
		for _, s := range list {
			_, name, _ := strings.Cut(s.Policy, "::")
			out = append(out, name)
		}
		return strings.Join(out, " "), total, branches
	}
	for _, tc := range []struct {
		q     Query
		want  string
		total int
	}{
		{Query{}, "OnOff Extension Everything Simple OnlyList Lists", 6},
		{Query{Limit: 2, Offset: 1}, "Extension Everything", 6},
		{Query{Offset: 10}, "", 6},
		{Query{Text: "EDITOR  set"}, "Everything", 1},
		{Query{Text: "the editor"}, "Extension Everything OnlyList OnOff Lists", 5}, // titles first, then the rest
		{Query{Text: "modeextra"}, "Everything", 1},                                 // the name of a value one of its choices writes
		{Query{Text: "spelling write"}, "OnOff", 1},                                 // the explain text
		{Query{Text: "no such thing"}, "", 0},
		{Query{Class: "user"}, "OnOff Lists", 2},
		{Query{Class: "machine", Category: "example software > tools > editor"}, "OnOff Everything OnlyList", 3},
	} {
		if got, total, _ := names(tc.q); got != tc.want || total != tc.total {
			t.Errorf("%+v: got %q (%d), want %q (%d)", tc.q, got, total, tc.want, tc.total)
		}
	}
	_, _, branches := names(Query{Category: "Example Software > Tools"})
	if !reflect.DeepEqual(branches, []Branch{{Category: "Example Software > Tools > Editor", Name: "Editor", Count: 4}}) {
		t.Errorf("branches %+v", branches)
	}
	_, _, branches = names(Query{})
	if !reflect.DeepEqual(branches, []Branch{{Category: "Example Software", Name: "Example Software", Count: 5}}) {
		t.Errorf("branches %+v", branches)
	}
}
