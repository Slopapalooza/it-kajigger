package rmm

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"kajigger/internal/app"
	"kajigger/internal/config"
)

// allowLoopbackChannels lets channels post to the test's own server, which listens on loopback.
func allowLoopbackChannels(t *testing.T) {
	t.Helper()
	prev := channelTransport
	channelTransport = http.DefaultTransport.(*http.Transport).Clone()
	t.Cleanup(func() { channelTransport = prev })
}

// The link of a channel message is one address below the public URL.
func TestNotificationLink(t *testing.T) {
	allowLoopbackChannels(t)
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = nil
		_ = json.NewDecoder(r.Body).Decode(&got)
	}))
	defer srv.Close()
	m := &module{a: &app.App{Cfg: &config.Config{PublicURL: "https://rmm.example.com"}}}
	for _, c := range []struct {
		n    notification
		want string
	}{
		{notification{}, "https://rmm.example.com"},
		{notification{ClientID: 3, DeviceID: 7}, "https://rmm.example.com/c/3/devices/7"},
		{notification{ClientID: 3, DeviceID: 7, Link: "/guest-links"}, "https://rmm.example.com/guest-links"},
		{notification{Link: "/admin/settings?tab=virustotal"}, "https://rmm.example.com/admin/settings?tab=virustotal"},
	} {
		if err := m.deliver(context.Background(), channel{Type: "webhook", Secret: srv.URL}, c.n); err != nil {
			t.Fatal(err)
		}
		if got["url"] != c.want {
			t.Errorf("%+v: url %v, want %s", c.n, got["url"], c.want)
		}
	}
}

// Every notification names its page by path: deliver puts the public URL in front, so one that starts with it already
// would link to nothing.
func TestNotificationLinksArePaths(t *testing.T) {
	fset := token.NewFileSet()
	_, here, _, _ := runtime.Caller(0)
	files, err := filepath.Glob(filepath.Join(filepath.Dir(here), "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	links := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if id, ok := lit.Type.(*ast.Ident); !ok || id.Name != "notification" {
				return true
			}
			for _, e := range lit.Elts {
				kv, ok := e.(*ast.KeyValueExpr)
				if !ok || kv.Key.(*ast.Ident).Name != "Link" {
					continue
				}
				links++
				ast.Inspect(kv.Value, func(n ast.Node) bool {
					if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "PublicURL" {
						t.Errorf("%s: Link holds the public URL, which deliver adds", fset.Position(kv.Pos()))
					}
					return true
				})
			}
			return true
		})
	}
	if links == 0 {
		t.Error("no notification with a Link found")
	}
}
