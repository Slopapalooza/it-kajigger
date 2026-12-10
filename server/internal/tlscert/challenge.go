package tlscert

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mholt/acmez/v3/acme"
)

// tokenRe is the ACME token alphabet (base64url, RFC 8555 section 8.1).
var tokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// ServeChallenge answers http-01 validations (and the reachability probe) at
// /.well-known/acme-challenge/{token}, on plain http and https. The answer comes from the database, so whichever
// server instance the CA reaches can give it.
func (s *Service) ServeChallenge(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	if !tokenRe.MatchString(token) {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var keyAuth string
	err := s.a.DB.QueryRow(ctx, `select key_auth from acme_challenges where token = $1 and type in ('http-01', 'probe')
		and expires_at > now()`, token).Scan(&keyAuth)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(keyAuth))
}

// storeChallenge saves an answer for an hour (an order gives up long before).
func (s *Service) storeChallenge(ctx context.Context, typ, token, name, keyAuth string) error {
	_, err := s.a.DB.Exec(ctx, `insert into acme_challenges(token, type, name, key_auth, expires_at) values($1, $2, $3, $4, now() + interval '1 hour')
		on conflict (token) do update set type = excluded.type, name = excluded.name, key_auth = excluded.key_auth, expires_at = excluded.expires_at`,
		token, typ, strings.ToLower(name), keyAuth)
	return err
}

func (s *Service) dropChallenge(ctx context.Context, token string) error {
	_, err := s.a.DB.Exec(context.WithoutCancel(ctx), `delete from acme_challenges where token = $1 or expires_at < now()`, token)
	return err
}

// httpSolver solves http-01: ServeChallenge answers from the stored row.
type httpSolver struct{ s *Service }

func (h httpSolver) Present(ctx context.Context, c acme.Challenge) error {
	return h.s.storeChallenge(ctx, ChallengeHTTP, c.Token, c.Identifier.Value, c.KeyAuthorization)
}

func (h httpSolver) CleanUp(ctx context.Context, c acme.Challenge) error {
	return h.s.dropChallenge(ctx, c.Token)
}

// alpnSolver solves tls-alpn-01: the TLS listener builds the challenge certificate from the stored row.
type alpnSolver struct{ s *Service }

func (h alpnSolver) Present(ctx context.Context, c acme.Challenge) error {
	return h.s.storeChallenge(ctx, ChallengeALPN, c.Token, c.Identifier.Value, c.KeyAuthorization)
}

func (h alpnSolver) CleanUp(ctx context.Context, c acme.Challenge) error {
	h.s.alpnMu.Lock()
	delete(h.s.alpnCache, strings.ToLower(c.Identifier.Value))
	h.s.alpnMu.Unlock()
	return h.s.dropChallenge(ctx, c.Token)
}
