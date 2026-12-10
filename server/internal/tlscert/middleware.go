package tlscert

import (
	"net/http"
	"strings"

	"kajigger/internal/httpx"
)

// Middleware applies the switch to https to every request:
//   - On https, HSTS (when turned on) once the server was switched.
//   - On plain http after the switch, browsers are redirected to the https address. Agent, remote-access, and API
//     requests keep working on plain http (agents move on their own, webhooks registered with the old address keep
//     arriving) until "HTTPS only" is turned on; then they are refused.
//   - Certificate checks (/.well-known/acme-challenge/) and /healthz always pass.
func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := s.cfg.Load()
		if httpx.RequestIsHTTPS(r) {
			if cfg.HSTS && cfg.Redirect {
				w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			} else if r.TLS != nil {
				// On this server's own https listener: makes browsers forget an HSTS setting that was turned off.
				w.Header().Set("Strict-Transport-Security", "max-age=0")
			}
			next.ServeHTTP(w, r)
			return
		}
		p := r.URL.Path
		addr := s.a.PublicURL()
		if !cfg.Redirect || !strings.HasPrefix(addr, "https://") || strings.HasPrefix(p, "/.well-known/acme-challenge/") || p == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		machine := strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/agent/") || strings.HasPrefix(p, "/remote/")
		switch {
		case !machine && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			// The target is the configured address, never the request's Host header.
			http.Redirect(w, r, addr+r.URL.RequestURI(), http.StatusFound)
		case cfg.HTTPSOnly:
			httpx.JSON(w, http.StatusForbidden, map[string]string{"error": "This server accepts only https. Use " + addr + ".", "code": "https_only"})
		default:
			next.ServeHTTP(w, r)
		}
	})
}
