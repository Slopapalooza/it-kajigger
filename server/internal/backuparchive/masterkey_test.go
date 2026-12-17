package backuparchive

import (
	"bytes"
	"testing"
)

func TestSealKeyOpensOnlyWithTheSameMasterKey(t *testing.T) {
	master, other, key := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	a, err := SealKey(master, key)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := SealKey(master, key)
	if a == b {
		t.Error("sealing the same key twice gave the same text")
	}
	got, err := OpenKey(master, a)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("open: %x, %v", got, err)
	}
	if _, err := OpenKey(other, a); err == nil {
		t.Error("opened with another master key")
	}
	if _, err := OpenKey(master, a[:len(a)-4]+"AAAA"); err == nil {
		t.Error("opened a changed text")
	}
	if _, err := SealKey(master[:16], key); err == nil {
		t.Error("sealed with a short master key")
	}
}

func TestOpensChecksTheKeyWithoutDecrypting(t *testing.T) {
	master := bytes.Repeat([]byte{5}, 32)
	var buf bytes.Buffer
	w, err := NewWriter(&buf, master, Header{Name: "20261217-020000-scheduled"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	h, _, err := ReadHeader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if !Opens(h, master) || Opens(h, bytes.Repeat([]byte{6}, 32)) || Opens(h, master[:31]) {
		t.Error("Opens gave the wrong answer")
	}
}
