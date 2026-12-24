package admx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestFolder reads a real PolicyDefinitions folder when ADMX_TEST_FOLDER names one (such as C:\Windows\PolicyDefinitions)
// and reports what it holds. Templates belong to their vendors, so none is kept in the repository.
func TestFolder(t *testing.T) {
	dir := os.Getenv("ADMX_TEST_FOLDER")
	if dir == "" {
		t.Skip("set ADMX_TEST_FOLDER to a PolicyDefinitions folder")
	}
	names, _ := filepath.Glob(filepath.Join(dir, "*.admx"))
	if len(names) == 0 {
		t.Fatal("no templates there")
	}
	start := time.Now()
	var files []*File
	settings, problems, extension := 0, 0, 0
	for _, name := range names {
		admx, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		base := strings.TrimSuffix(filepath.Base(name), filepath.Ext(name))
		adml, err := os.ReadFile(filepath.Join(dir, "en-US", base+".adml"))
		if err != nil {
			t.Logf("%s: no language file", base)
			adml = nil
		}
		f, err := Parse(admx, adml)
		if err != nil {
			t.Errorf("%s: %v", base, err)
			continue
		}
		files = append(files, f)
		settings += len(f.Settings)
		problems += len(f.Problems)
		for _, p := range f.Problems {
			t.Logf("%s: %s: %s", base, p.Policy, p.Reason)
		}
	}
	c := Build(files)
	t.Logf("%d files, %d settings, %d not usable, %d in the catalog, in %s", len(names), settings, problems, c.Len(), time.Since(start))
	noCategory, noTitle, noSupported, noDisable, kinds := 0, 0, 0, 0, map[string]int{}
	for _, e := range c.entries {
		if e.Category == "" {
			noCategory++
			t.Logf("no category: %s", e.Policy)
		}
		if _, name, _ := strings.Cut(e.Policy, "::"); e.Title == name {
			noTitle++
		}
		if e.SupportedOn == "" {
			noSupported++
		}
		if e.NeedsExtension {
			extension++
		}
		if len(e.Values(false, nil)) == 0 {
			noDisable++
		}
		for i := range e.Options {
			o := &e.Options[i]
			kinds[o.Kind]++
			if o.Label == "" && len(e.Options) > 1 {
				t.Logf("no label: %s %s", e.Policy, o.ID)
			}
			if o.Default == nil && (o.Kind == KindDecimal || o.Kind == KindEnum) {
				kinds[o.Kind+" without default"]++
			}
		}
	}
	t.Logf("no category %d, no title %d, no supported-on %d, needs an extension %d, no values when disabled %d, options %v",
		noCategory, noTitle, noSupported, extension, noDisable, kinds)
	start = time.Now()
	hits, total, branches := c.Search(Query{Text: "windows update", Limit: 5})
	t.Logf("%q: %d found in %s, %v", "windows update", total, time.Since(start), branches)
	for _, s := range hits {
		t.Logf("  %s | %s | %s", s.Title, s.Category, s.Class)
	}
}
