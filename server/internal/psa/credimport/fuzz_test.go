package credimport

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzParse reads an export from another password manager with the format left to detection, as an upload without
// a chosen format is read. The samples of every format are the starting points.
func FuzzParse(f *testing.F) {
	files, err := os.ReadDir("testdata")
	if err != nil {
		f.Fatal(err)
	}
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join("testdata", file.Name()))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data, file.Name())
	}
	f.Fuzz(func(t *testing.T, data []byte, name string) {
		res, err := Parse(data, name, "")
		if err == nil && res == nil {
			t.Fatal("neither a result nor an error")
		}
	})
}
