package signing

import (
	"net/http"
	"testing"
)

func TestTimestampRedirectsStayOnTheHost(t *testing.T) {
	req := func(raw string) *http.Request {
		r, err := http.NewRequest("POST", raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := req("http://timestamp.example.com/")
	if err := sameHostRedirect(req("https://timestamp.example.com/tsa"), []*http.Request{first}); err != nil {
		t.Errorf("http to https on the same host refused: %v", err)
	}
	if err := sameHostRedirect(req("http://169.254.169.254/latest"), []*http.Request{first}); err != http.ErrUseLastResponse {
		t.Errorf("a redirect to another host was followed")
	}
	if err := sameHostRedirect(req("https://timestamp.example.com/"), []*http.Request{first, first, first}); err != http.ErrUseLastResponse {
		t.Errorf("more than three redirects were followed")
	}
}
