package config

import "testing"

func TestParseProxies(t *testing.T) {
	if got, err := parseProxies(""); err != nil || got != nil {
		t.Fatalf(`"" = %v, %v; want nil (the default ranges)`, got, err)
	}
	if got, err := parseProxies("none"); err != nil || got == nil || len(got) != 0 {
		t.Fatalf(`"none" = %v, %v; want an empty list`, got, err)
	}
	got, err := parseProxies("10.1.2.3, 172.20.0.0/16, ::1")
	if err != nil || len(got) != 3 {
		t.Fatalf("list = %v, %v", got, err)
	}
	if got[0].String() != "10.1.2.3/32" || got[1].String() != "172.20.0.0/16" || got[2].String() != "::1/128" {
		t.Fatalf("parsed %v", got)
	}
	if _, err := parseProxies("10.0.0.0/8, nonsense"); err == nil {
		t.Fatal("a bad entry should be an error")
	}
}

func TestParseSwitch(t *testing.T) {
	for v, want := range map[string]bool{"": false, "0": false, "false": false, " FALSE ": false, "1": true, "true": true, "True": true} {
		if got, err := parseSwitch("X", v); err != nil || got != want {
			t.Fatalf("%q = %v, %v; want %v", v, got, err, want)
		}
	}
	for _, v := range []string{"on", "yes", "2", "allow"} {
		if got, err := parseSwitch("X", v); err == nil || got {
			t.Fatalf("%q = %v, %v; want an error", v, got, err)
		}
	}
}
