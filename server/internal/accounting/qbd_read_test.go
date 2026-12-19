package accounting

import (
	"errors"
	"strings"
	"testing"
)

func soapCall(method, fields string) string {
	return `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
		`<` + method + ` xmlns="http://developer.intuit.com/">` + fields + `</` + method + `></soap:Body></soap:Envelope>`
}

// Only a call with a live session's ticket may be large; everything else is read up to a small limit, before any
// password check could matter.
func TestQBWCRequestSizes(t *testing.T) {
	live := func(ticket string) bool { return ticket == "good" }
	big := strings.Repeat("x", qbwcMaxSmall+10)

	small := soapCall("authenticate", "<strUserName>u</strUserName><strPassword>p</strPassword>")
	if body, err := readQBWC(strings.NewReader(small), live); err != nil || string(body) != small {
		t.Fatalf("small call: %v", err)
	}
	for name, req := range map[string]string{
		"large authenticate":          soapCall("authenticate", "<strUserName>"+big+"</strUserName>"),
		"large connectionError":       soapCall("connectionError", "<ticket>good</ticket><message>"+big+"</message>"),
		"large response, no ticket":   soapCall("receiveResponseXML", "<response>"+big+"</response>"),
		"large response, dead ticket": soapCall("receiveResponseXML", "<ticket>old</ticket><response>"+big+"</response>"),
		"not SOAP":                    big,
	} {
		if _, err := readQBWC(strings.NewReader(req), live); !errors.Is(err, errQBWCTooLarge) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, method := range []string{"receiveResponseXML", "sendRequestXML"} {
		req := soapCall(method, "<ticket> good </ticket><response>"+big+"</response>")
		if body, err := readQBWC(strings.NewReader(req), live); err != nil || len(body) != len(req) {
			t.Errorf("%s with a live ticket: %v (%d of %d bytes)", method, err, len(body), len(req))
		}
	}
	// A SOAP header before the body does not confuse the method.
	hdr := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Header><x><ticket>good</ticket></x></soap:Header>` +
		`<soap:Body><receiveResponseXML><ticket>good</ticket><response>` + big + `</response></receiveResponseXML></soap:Body></soap:Envelope>`
	if _, err := readQBWC(strings.NewReader(hdr), live); err != nil {
		t.Errorf("with a header: %v", err)
	}
}

func TestClipRunes(t *testing.T) {
	if got := clipRunes("héllo", 2); got != "hé…" {
		t.Errorf("clipRunes = %q", got)
	}
	if got := clipRunes("ok", 5); got != "ok" {
		t.Errorf("clipRunes = %q", got)
	}
}
