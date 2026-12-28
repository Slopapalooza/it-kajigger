package admx

import (
	"os"
	"testing"
)

// FuzzParse reads a policy template and its language file, which an administrator uploads, and builds the catalog
// the settings pages are drawn from.
func FuzzParse(f *testing.F) {
	for _, name := range []string{"base", "tools"} {
		x, err := os.ReadFile("testdata/" + name + ".admx")
		if err != nil {
			f.Fatal(err)
		}
		l, err := os.ReadFile("testdata/" + name + ".adml")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(x, l)
		f.Add(x, []byte(nil))
	}
	f.Fuzz(func(t *testing.T, x, l []byte) {
		file, err := Parse(x, l)
		if err != nil {
			return
		}
		if file == nil {
			t.Fatal("neither a file nor an error")
		}
		Build([]*File{file})
	})
}
