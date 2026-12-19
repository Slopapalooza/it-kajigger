package rmm

import "testing"

func TestValidRequesterEmail(t *testing.T) {
	for s, want := range map[string]bool{
		"pat@example.com":                    true,
		"pat.smith+help@sub.example.org":     true,
		"Pat <pat@example.com>":              false,
		"pat@example.com, eve@example.net":   false,
		"pat@localhost":                      false,
		"not an address":                     false,
		"pat@example.com\r\nBcc: x@evil.com": false,
	} {
		if got := validRequesterEmail(s); got != want {
			t.Errorf("validRequesterEmail(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestMarkdownText(t *testing.T) {
	if got := markdownText("[click](https://x.test)\n# big"); got != `\[click\]\(https://x\.test\) \# big` {
		t.Fatalf("got %q", got)
	}
}
