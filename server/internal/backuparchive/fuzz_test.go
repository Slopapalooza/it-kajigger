package backuparchive

import (
	"bytes"
	"io"
	"testing"
)

// FuzzReader opens what the first-run page and the restore page are given as a backup archive, before anyone has
// shown they hold the key: the header is read, the key is checked against it, and the contents are read to the end.
func FuzzReader(f *testing.F) {
	master := key(7)
	var out bytes.Buffer
	w, err := NewWriter(&out, master, Header{Name: "20270101-020000-0.1.27-scheduled", Version: "0.1.27", Kind: "scheduled"})
	if err != nil {
		f.Fatal(err)
	}
	if _, err := w.Write(bytes.Repeat([]byte("backup "), 1000)); err != nil {
		f.Fatal(err)
	}
	if err := w.Close(); err != nil {
		f.Fatal(err)
	}
	whole := out.Bytes()
	f.Add(whole)
	f.Add(whole[:len(whole)/2])
	f.Add([]byte("not an archive"))
	f.Fuzz(func(t *testing.T, archive []byte) {
		_, _, _ = ReadHeader(bytes.NewReader(archive))
		r, _, err := NewReader(bytes.NewReader(archive), master)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, r)
	})
}
