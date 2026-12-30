package aeszip

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"kajigger/internal/aeszip/ziptest"
)

func TestWriter(t *testing.T) {
	when := time.Date(2026, 12, 29, 21, 4, 6, 0, time.UTC)
	text := strings.Repeat("The same words again. ", 500)
	big := bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7}, 20011) // not a multiple of any block or buffer size
	var buf bytes.Buffer
	w := NewWriter(&buf, "correct")
	if err := errors.Join(
		w.Add("Folder/Übersicht.md", when, []byte(text)),
		w.Add("short.txt", when, []byte("x")),
		w.Add("empty.txt", when, nil),
		w.AddFrom("big.bin", when, int64(len(big)), bytes.NewReader(big)),
		w.Close(),
	); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte("The same words")) || bytes.Contains(buf.Bytes(), []byte{1, 2, 3, 4, 5, 6, 7, 1, 2}) {
		t.Error("the file holds readable content")
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{"Folder/Übersicht.md": []byte(text), "short.txt": []byte("x"), "empty.txt": {}, "big.bin": big}
	if len(zr.File) != len(want) {
		t.Fatalf("%d entries, want %d", len(zr.File), len(want))
	}
	salts := map[string]bool{}
	for _, f := range zr.File {
		got, err := ziptest.Open(f, "correct")
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		if !bytes.Equal(got, want[f.Name]) || f.UncompressedSize64 != uint64(len(got)) {
			t.Errorf("%s came back different (%d bytes, header says %d)", f.Name, len(got), f.UncompressedSize64)
		}
		if !f.Modified.Equal(when) {
			t.Errorf("%s: modified %v, want %v", f.Name, f.Modified, when)
		}
		if _, err := ziptest.Open(f, "wrong"); err == nil {
			t.Errorf("%s opened with a wrong password", f.Name)
		}
		r, _ := f.OpenRaw()
		salt := make([]byte, 16)
		_, _ = io.ReadFull(r, salt)
		if salts[string(salt)] {
			t.Error("two entries share a salt")
		}
		salts[string(salt)] = true
	}
}

func TestWriterRefuses(t *testing.T) {
	now := time.Now()
	if NewWriter(io.Discard, "").Add("a", now, []byte("x")) == nil {
		t.Error("an empty password was accepted")
	}
	if NewWriter(io.Discard, "k").AddFrom("a", now, 5, strings.NewReader("1234")) == nil {
		t.Error("a file shorter than its size was accepted")
	}
	if NewWriter(io.Discard, "k").AddFrom("a", now, 3, strings.NewReader("1234")) == nil {
		t.Error("a file longer than its size was accepted")
	}
	if NewWriter(io.Discard, "k").AddFrom("a", now, 1<<32, strings.NewReader("")) == nil {
		t.Error("a file over 4 GiB was accepted, which this writer cannot describe")
	}
}
