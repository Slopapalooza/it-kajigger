package main

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/access"
	"kajigger/internal/accounting"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/billing"
	"kajigger/internal/branding"
	"kajigger/internal/clientexport"
	"kajigger/internal/config"
	"kajigger/internal/core"
	"kajigger/internal/fields"
	"kajigger/internal/jit"
	"kajigger/internal/netbox"
	"kajigger/internal/psa"
	"kajigger/internal/reports"
	"kajigger/internal/rmm"
	"kajigger/internal/update"
)

// Routes that are not behind the signed-in middleware (or are only for one's own account).
var publicRoute = regexp.MustCompile(`^/(auth/|public/|setup/|stripe/webhook$|me$|me/|portal/)`)

// Every write route a technician can reach must be in the access route table (mount every module main mounts). A route that is not falls back
// to "administrators only", which locks technicians out of a new feature without anyone noticing.
func TestEveryWriteRouteHasAPermission(t *testing.T) {
	a := &app.App{Cfg: &config.Config{PublicURL: "http://localhost"}, Auth: &auth.Service{}}
	r := chi.NewRouter()
	r.Route("/api/v1", func(api chi.Router) {
		priv := api.With(auth.Require)
		core.Mount(api, priv, a)
		psa.Mount(api, priv, a)
		billing.Mount(api, priv, a)
		netbox.Mount(api, priv, a)
		clientexport.Mount(priv, a)
		rmm.Mount(api, priv, a)
		jit.Mount(api, priv, a)
		fields.Mount(priv, a)
		reports.Mount(priv, a)
		accounting.Mount(api, priv, a)
		update.Mount(api, priv, a)
		branding.Mount(api, priv, a)
	})
	param := regexp.MustCompile(`\{[^}]+\}`)
	var missing []string
	err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		path := strings.TrimSuffix(strings.TrimPrefix(route, "/api/v1"), "/")
		path = strings.ReplaceAll(path, "/*", "")
		if path == "" || publicRoute.MatchString(path) {
			return nil
		}
		concrete := param.ReplaceAllString(path, "1")
		if method == http.MethodGet || method == http.MethodHead {
			return nil
		}
		if _, ok := access.Match(method, concrete); !ok {
			missing = append(missing, method+" "+path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) > 0 {
		t.Fatalf("write routes missing from internal/access route table:\n  %s", strings.Join(missing, "\n  "))
	}
}
