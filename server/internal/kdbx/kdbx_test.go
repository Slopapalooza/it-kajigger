package kdbx

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"kajigger/internal/kdbx/kdbxtest"
)

func TestWrite(t *testing.T) {
	db := Database{Name: "Harborview & Sons", Groups: []Group{
		{Name: "Credentials", Entries: []Entry{
			{Title: "Firewall", Username: "admin", Password: `p<a>s&s"wörd` + "\t1", URL: "https://10.0.0.1/", Notes: "line 1\nline 2",
				OTPSecret: "JBSWY3DPEHPK3PXP", Modified: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)},
			{Title: "Empty"},
			{Title: "Fields", Password: "second", Fields: []Field{{Name: "PIN", Value: "1234", Secret: true}, {Name: "pin", Value: "5678"},
				{Name: "Password", Value: "third", Secret: true}, {Name: "Unset"}}},
		}},
		{Name: "None"},
	}}
	var buf bytes.Buffer
	if err := Write(&buf, db, "correct"); err != nil {
		t.Fatal(err)
	}
	got, err := kdbxtest.Open(buf.Bytes(), "correct")
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"":                                           "Harborview & Sons",
		"Credentials/Firewall/UserName":              "admin",
		"Credentials/Firewall/Password":              `p<a>s&s"wörd` + "\t1",
		"Credentials/Firewall/URL":                   "https://10.0.0.1/",
		"Credentials/Firewall/Notes":                 "line 1\nline 2",
		"Credentials/Firewall/otp":                   "otpauth://totp/Firewall:admin?digits=6&issuer=Firewall&period=30&secret=JBSWY3DPEHPK3PXP",
		"Credentials/Empty/Password":                 "",
		"Credentials/Fields/Password":                "second",
		"Credentials/Fields/PIN":                     "1234",
		"Credentials/Fields/pin 2":                   "5678",
		"Credentials/Fields/Password 2":              "third",
		"Credentials/Firewall/TimeOtp-Secret-Base32": "JBSWY3DPEHPK3PXP",
	} {
		if v, ok := got[path]; !ok || v != want {
			t.Errorf("%s = %q, want %q", path, v, want)
		}
	}
	if _, ok := got["Credentials/Fields/Unset"]; ok {
		t.Error("a field without a value was written")
	}
	if _, err := kdbxtest.Open(buf.Bytes(), "wrong"); err == nil {
		t.Error("a wrong password opened the file")
	}
	if bytes.Contains(buf.Bytes(), []byte("Firewall")) {
		t.Error("the file holds readable text")
	}
	damaged := bytes.Clone(buf.Bytes())
	damaged[len(damaged)-60] ^= 1
	if _, err := kdbxtest.Open(damaged, "correct"); err == nil {
		t.Error("a damaged file opened")
	}
	if err := Write(io.Discard, db, ""); err == nil {
		t.Error("an empty password was accepted")
	}
}

func TestClean(t *testing.T) {
	e := Entry{Title: "a\x01b", Username: "tab\tstays", Password: "p\x02w", Notes: "one\r\ntwo\x1b[0m",
		Fields: []Field{{Name: "x", Value: "\uffff1"}, {Name: "y", Value: "\x03", Secret: true}}}
	if !e.Clean() || e.Clean() {
		t.Error("changed only the first time")
	}
	want := Entry{Title: "ab", Username: "tab\tstays", Password: "p\x02w", Notes: "one\r\ntwo[0m",
		Fields: []Field{{Name: "x", Value: "1"}, {Name: "y", Value: "\x03", Secret: true}}}
	if !reflect.DeepEqual(e, want) {
		t.Errorf("got %+v", e)
	}
	var buf bytes.Buffer
	if err := Write(&buf, Database{Name: "D", Groups: []Group{{Name: "G", Entries: []Entry{e}}}}, "k"); err != nil {
		t.Fatal(err)
	}
	if got, err := kdbxtest.Open(buf.Bytes(), "k"); err != nil || got["G/ab/Password"] != "p\x02w" || strings.Contains(fmt.Sprint(got), "\ufffd") {
		t.Errorf("read back %q, %v", got, err)
	}
}

// More than one block, and never the same bytes twice.
func TestWriteLarge(t *testing.T) {
	var db Database
	g := Group{Name: "G"}
	for i := range 3 {
		// Random-looking text, so it stays larger than a block when compressed.
		var b strings.Builder
		sum := sha256.Sum256([]byte{byte(i)})
		for b.Len() < 1<<20 {
			sum = sha256.Sum256(sum[:])
			b.WriteString(base64.StdEncoding.EncodeToString(sum[:]))
		}
		g.Entries = append(g.Entries, Entry{Title: string(rune('a' + i)), Password: b.String()})
	}
	db.Groups = []Group{g}
	var one, two bytes.Buffer
	if err := errors.Join(Write(&one, db, "k"), Write(&two, db, "k")); err != nil {
		t.Fatal(err)
	}
	if one.Len() < 2*blockSize {
		t.Fatalf("only %d bytes: this does not test several blocks", one.Len())
	}
	if bytes.Equal(one.Bytes()[100:200], two.Bytes()[100:200]) {
		t.Error("two files share their seeds")
	}
	got, err := kdbxtest.Open(one.Bytes(), "k")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range g.Entries {
		if got["G/"+e.Title+"/Password"] != e.Password {
			t.Errorf("entry %s came back different", e.Title)
		}
	}
}
