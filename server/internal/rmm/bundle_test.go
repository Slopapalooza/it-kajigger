package rmm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadBundle(t *testing.T) {
	dir := t.TempDir()
	if b, err := readBundle(dir); err != nil || b != nil {
		t.Fatalf("no bundle.json: got %v, %v", b, err)
	}
	sum := strings.Repeat("ab", 32)
	write := func(s string) {
		if err := os.WriteFile(filepath.Join(dir, "bundle.json"), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"builds":[
		{"component":"remote","version":"1.5.3-itkj.10","os":"windows","arch":"x86_64","file":"ITKJ-Remote-1.5.3-itkj.10-install.exe","sha256":"` + sum + `","size":5},
		{"component":"agent","version":"0.1.30","os":"windows","arch":"x86_64","file":"itkj-agent-0.1.30-windows-x86_64.exe","sha256":"` + sum + `","size":5},
		{"component":"jit_ui","version":"0.1.30","os":"windows","arch":"x86_64","file":"a.exe","sha256":"` + sum + `","size":5},
		{"component":"tray","version":"0.1.30","os":"windows","arch":"x86_64","file":"t.exe","sha256":"` + sum + `","size":5}]}`)
	b, err := readBundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range b {
		got = append(got, x.Component)
	}
	if strings.Join(got, ",") != "tray,agent,jit_ui,remote" {
		t.Fatalf("order: %v", got)
	}
	for _, bad := range []string{
		`{"component":"other","version":"0.1.30","os":"windows","arch":"x86_64","file":"a.exe","sha256":"` + sum + `","size":5}`,
		`{"component":"agent","version":"x","os":"windows","arch":"x86_64","file":"a.exe","sha256":"` + sum + `","size":5}`,
		`{"component":"agent","version":"0.1.30","os":"windows","arch":"x86_64","file":"../a.exe","sha256":"` + sum + `","size":5}`,
		`{"component":"agent","version":"0.1.30","os":"windows","arch":"x86_64","file":"sub\\a.exe","sha256":"` + sum + `","size":5}`,
		`{"component":"agent","version":"0.1.30","os":"windows","arch":"x86_64","file":"a.exe","sha256":"abc","size":5}`,
		`{"component":"agent","version":"0.1.30","os":"windows","arch":"x86_64","file":"a.exe","sha256":"` + sum + `","size":0}`,
	} {
		write(`{"builds":[` + bad + `]}`)
		if _, err := readBundle(dir); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
