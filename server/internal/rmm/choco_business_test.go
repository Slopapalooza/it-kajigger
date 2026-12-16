package rmm

import (
	"encoding/json"
	"strings"
	"testing"
)

const testChocoLicense = `<?xml version="1.0" encoding="utf-8"?>
<license id="00000000-0000-0000-0000-000000000001" expiration="2027-06-30T00:00:00.0000000" type="Business">
  <name>Example Company</name>
  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignatureValue>c2lnbmVk</SignatureValue></Signature>
</license>`

func TestParseChocoLicense(t *testing.T) {
	lic, err := parseChocoLicense([]byte(testChocoLicense))
	if err != nil {
		t.Fatal(err)
	}
	if lic.Name != "Example Company" || lic.Type != "Business" || lic.ID != "00000000-0000-0000-0000-000000000001" ||
		lic.Expires == nil || lic.Expires.Format("2006-01-02") != "2027-06-30" {
		t.Errorf("license: %+v", lic)
	}
	for _, bad := range []string{"", "not xml", `<license><name>x</name></license>`, `<other><Signature/></other>`} {
		if _, err := parseChocoLicense([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestChocoSourceURLAndPayload(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://repo.example.com/repository/choco/": true, "http://10.0.0.5:8081/nuget": true,
		"ftp://repo": false, "https://": false, `https://x/"evil`: false, "https://a b": false, "C:\\packages": false,
	} {
		if validChocoSourceURL(u) != ok {
			t.Errorf("validChocoSourceURL(%q) != %v", u, ok)
		}
	}
	out := withChocoSettings(json.RawMessage(`{"package":"zoom"}`), map[string]any{"community": false})
	if !strings.Contains(string(out), `"package":"zoom"`) || !strings.Contains(string(out), `"chocolatey":{"community":false}`) {
		t.Errorf("payload: %s", out)
	}
	if out := withChocoSettings(json.RawMessage(`{}`), map[string]any{"license": "x"}); !strings.Contains(string(out), `"chocolatey"`) {
		t.Errorf("empty payload: %s", out)
	}
}
