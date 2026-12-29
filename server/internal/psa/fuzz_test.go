package psa

import "testing"

// FuzzRDAP reads a domain registry's answer to a lookup. Which registry answers depends on the domain a
// technician enters, so the answer is outside input.
func FuzzRDAP(f *testing.F) {
	f.Add([]byte(`{"events":[{"eventAction":"registration","eventDate":"2019-04-01T10:00:00Z"},{"eventAction":"expiration","eventDate":"2027-04-01T10:00:00Z"}],` +
		`"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Registrar"]]]}],"nameservers":[{"ldhName":"NS1.EXAMPLE.NET"}],"status":["active"]}`))
	f.Add([]byte(`{"events":"none","entities":[{"vcardArray":["vcard",[["fn"]]]}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		reg, err := parseRDAP(raw)
		if err == nil && reg == nil {
			t.Fatal("neither a registration nor an error")
		}
	})
}
