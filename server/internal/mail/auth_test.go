package mail

import "testing"

func TestSenderAuth(t *testing.T) {
	cases := []struct {
		name   string
		values []string
		from   string
		want   string
	}{
		{"none", nil, "veeam@x.com", ""},
		{"dmarc pass", []string{"mx.example.com; spf=fail smtp.mailfrom=x.com; dkim=fail; dmarc=pass action=none"}, "veeam@x.com", "pass"},
		{"dmarc fail", []string{"spf=pass smtp.mailfrom=x.com; dkim=pass header.d=x.com; dmarc=fail (p=reject)"}, "veeam@x.com", "fail"},
		{"spf fail no dkim", []string{"mx.example.com; spf=fail smtp.mailfrom=x.com; dkim=none"}, "veeam@x.com", "fail"},
		{"spf softfail dkim pass", []string{"spf=softfail smtp.mailfrom=x.com; dkim=pass header.d=x.com"}, "veeam@x.com", "pass"},
		{"no verdict", []string{"mx.example.com; none"}, "veeam@x.com", ""},
		// Only the topmost header counts: one further down may come from the sender.
		// Without DMARC, a DKIM pass outweighs an SPF failure only when the signature is the From domain's own.
		{"spf fail, dkim pass of another domain", []string{"spf=fail smtp.mailfrom=x.com; dkim=pass header.d=attacker.example"}, "veeam@x.com", "fail"},
		{"spf fail, dkim pass of a parent domain", []string{"spf=fail smtp.mailfrom=x.com; dkim=pass header.d=x.com"}, "alerts@mail.x.com", "pass"},
		{"only dkim pass of another domain", []string{"mx; dkim=pass header.d=attacker.example"}, "veeam@x.com", ""},
		{"forged lower header", []string{"mx.example.com; spf=fail smtp.mailfrom=x.com", "fake; dmarc=pass"}, "veeam@x.com", "fail"},
	}
	for _, c := range cases {
		if got := senderAuth(c.values, c.from); got != c.want {
			t.Errorf("%s: senderAuth = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestParseSenderAuth(t *testing.T) {
	raw := "Authentication-Results: mx.receiver.com; spf=fail smtp.mailfrom=veeam@client.com; dkim=none; dmarc=fail\r\n" +
		"Authentication-Results: attacker; dmarc=pass\r\n" +
		"From: veeam@client.com\r\nTo: support@msp.com\r\nSubject: [Success] Daily\r\n\r\nbody\r\n"
	in, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if in.SenderAuth != "fail" {
		t.Errorf("SenderAuth = %q, want fail", in.SenderAuth)
	}
}
