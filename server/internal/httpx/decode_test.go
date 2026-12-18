package httpx

import (
	"net/http"
	"strings"
	"testing"
)

// A JSON body dressed as a multipart form is refused: the access middleware leaves the body of multipart upload
// routes to their handlers, so a JSON handler must not accept one (review A2-01).
func TestDecodeRefusesMultipart(t *testing.T) {
	for _, c := range []struct {
		contentType string
		ok          bool
	}{
		{"application/json", true},
		{"", true},           // API clients that send no Content-Type
		{"text/plain", true}, // read as JSON whatever it says
		{"multipart/form-data; boundary=x", false},
		{" Multipart/Mixed", false},
	} {
		r, _ := http.NewRequest("POST", "/api/v1/x", strings.NewReader(`{"client_id": 9}`))
		if c.contentType != "" {
			r.Header.Set("Content-Type", c.contentType)
		}
		var v map[string]any
		err := Decode(r, &v)
		if (err == nil) != c.ok {
			t.Errorf("%q: ok=%v, err=%v", c.contentType, c.ok, err)
		}
	}
}
