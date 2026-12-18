package rmm

import (
	"testing"

	"github.com/gosnmp/gosnmp"
)

func sampleTrap(t testing.TB) []byte {
	t.Helper()
	p := &gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: "itkj-test", PDUType: gosnmp.SNMPv2Trap, RequestID: 7,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(42)},
			{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.99999.0.1"},
			{Name: ".1.3.6.1.4.1.99999.1", Type: gosnmp.OctetString, Value: []byte("Job Nightly finished with Success")},
		}}
	b, err := p.MarshalMsg()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestParseTrap: a v2c trap decodes; junk and v3 are dropped without a panic (B-25).
func TestParseTrap(t *testing.T) {
	p := parseTrap(sampleTrap(t))
	if p == nil || p.Community != "itkj-test" || len(p.Variables) != 3 {
		t.Fatalf("sample trap: %+v", p)
	}
	for _, junk := range [][]byte{nil, {0x30}, {0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, []byte("not a trap")} {
		if parseTrap(junk) != nil {
			t.Fatalf("junk %x decoded", junk)
		}
	}
}

// FuzzParseTrap keeps the unauthenticated decoder under fuzzing: go test -run '^$' -fuzz FuzzParseTrap ./internal/rmm/
func FuzzParseTrap(f *testing.F) {
	f.Add(sampleTrap(f))
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x01})
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = parseTrap(b)
	})
}

func TestWeakCommunity(t *testing.T) {
	for c, want := range map[string]bool{"public": true, " Private ": true, "short": true, "community": true, "k8#Backups-2026": false} {
		if weakCommunity(c) != want {
			t.Errorf("weakCommunity(%q) != %v", c, want)
		}
	}
}
