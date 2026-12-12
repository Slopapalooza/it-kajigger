package tlscert

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

// ITKJ Remote's rendezvous server (hbbs) fetches the key that verifies session tokens from GET /remote/v1/token-key,
// every five minutes. When the server address is https and hbbs asks over plain http, the answer names the https
// address (AddressHint), and hbbs moves there on its own after checking that it gets the same key (remote/server
// patch 0028). The "HTTPS only" refusal carries the same hint, so an hbbs that starts after HTTPS only was turned on
// moves too.
//
// The middleware notes each fetch, so the HTTPS page can show which way hbbs fetches and warn before HTTPS only
// cuts off one that has not moved.

const (
	// TokenKeyPath is where hbbs fetches the token key.
	TokenKeyPath = "/remote/v1/token-key"
	// keyFetchSetting stores the last fetch over each scheme, so a server restart does not forget them.
	keyFetchSetting = "remote_key_fetches"
	// keyFetchShown is how long a fetch is shown. hbbs fetches every five minutes, so an older one means that hbbs
	// stopped or now has the key spelled out (ITKJ_TOKEN_PUBLIC_KEY).
	keyFetchShown = 24 * time.Hour
	// keyFetchRecent: a fetch within three refresh intervals comes from an hbbs that is still running.
	keyFetchRecent = 15 * time.Minute
	// keyFetchSave is how often a fetch that changes nothing is written to the database.
	keyFetchSave = 4 * time.Minute
	// keyFetchFloor is the least time between two writes for one scheme, however the fetches differ.
	keyFetchFloor = 10 * time.Second
	// keylessEvery: hbbs asks again every 15 seconds while it has no key (every 5 minutes once it has one), so
	// fetches this close together come from one that has no key and refuses every remote session.
	keylessEvery = time.Minute
	// movingClient starts the User-Agent of an hbbs that moves to https on its own.
	movingClient = "itkj-hbbs/"
)

// keyFetch is one fetch of the token key.
type keyFetch struct {
	At      time.Time `json:"at"`
	From    string    `json:"from"`
	Client  string    `json:"client"`
	Refused bool      `json:"refused,omitempty"`
	// Interval is the time since the fetch before it over the same scheme, when that was within ten minutes.
	Interval time.Duration `json:"interval,omitempty"`
}

type keyFetches struct {
	HTTP  *keyFetch `json:"http,omitempty"`
	HTTPS *keyFetch `json:"https,omitempty"`
}

// AddressHint is what an answer over plain http adds for hbbs: the https address to move to, and the ports the
// server's https listener may be reached on from where hbbs is (the host port Docker publishes, then the listener's
// own port inside the container). nil while the server address is not https.
func AddressHint(a *app.App) map[string]any {
	addr := a.PublicURL()
	if !strings.HasPrefix(addr, "https://") {
		return nil
	}
	var ports []int
	add := func(p int) {
		for _, q := range ports {
			if q == p {
				return
			}
		}
		if p > 0 && p < 65536 {
			ports = append(ports, p)
		}
	}
	add(a.Cfg.PublishedHTTPSPort)
	if _, p, err := net.SplitHostPort(a.Cfg.TLSListen); err == nil {
		n, _ := strconv.Atoi(p)
		add(n)
	}
	hint := map[string]any{"server_url": addr}
	if len(ports) > 0 {
		hint["https_ports"] = ports
	}
	return hint
}

// clientName is the User-Agent as recorded: printable, at most 80 characters.
func clientName(ua string) string {
	ua = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, strings.TrimSpace(ua))
	if len(ua) > 80 {
		ua = ua[:80]
	}
	return ua
}

// loadKeyFetches reads the stored fetches (at startup).
func (s *Service) loadKeyFetches(ctx context.Context) error {
	var f keyFetches
	if _, err := s.a.GetSetting(ctx, keyFetchSetting, &f); err != nil {
		return err
	}
	s.keyMu.Lock()
	s.keyFetches = f
	s.keyMu.Unlock()
	return nil
}

// noteKeyFetch records a request for the token key. It is written to the database when it differs from the last
// one over that scheme (another client, refused or not), or every few minutes, never more than every ten seconds.
func (s *Service) noteKeyFetch(r *http.Request, https, refused bool) {
	f := &keyFetch{At: time.Now().UTC(), From: httpx.ClientIP(r), Client: clientName(r.UserAgent()), Refused: refused}
	s.keyMu.Lock()
	slot, written := &s.keyFetches.HTTP, &s.keyWritten[0]
	if https {
		slot, written = &s.keyFetches.HTTPS, &s.keyWritten[1]
	}
	prev := *slot
	if prev != nil && f.At.Sub(prev.At) < 10*time.Minute {
		// At least a nanosecond: the wall clock can give two fetches the same time, and 0 means no fetch before.
		f.Interval = max(f.At.Sub(prev.At), time.Nanosecond)
	}
	*slot = f
	since := f.At.Sub(*written)
	changed := prev == nil || prev.Client != f.Client || prev.Refused != f.Refused || prev.From != f.From
	save := since >= keyFetchSave || (changed && since >= keyFetchFloor)
	if save {
		*written = f.At
	}
	snapshot := s.keyFetches
	s.keyMu.Unlock()
	if !save || s.a.DB == nil { // no database in unit tests
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.a.SetSetting(ctx, keyFetchSetting, snapshot); err != nil {
			slog.Warn("could not save the token key fetch", "err", err)
		}
	}()
}

// remoteKeyState is how ITKJ Remote's rendezvous server fetches the token key, for the HTTPS page.
type remoteKeyState struct {
	// State: "" (no fetch in the last day), "https", or over plain http: "moving" (it moves to https at its next
	// fetch), "stuck" (it fetched after the address became https and did not move: its log says why), "old" (it
	// cannot move on its own).
	State   string     `json:"state"`
	At      *time.Time `json:"at"`
	From    string     `json:"from"`
	Client  string     `json:"client"`
	Refused bool       `json:"refused"`
	// Recent: the last fetch was within fifteen minutes, so that hbbs is still running.
	Recent bool `json:"recent"`
	// NoKey: it fetches over plain http as often as an hbbs that has no key, which refuses every remote session.
	NoKey bool `json:"no_key"`
}

func (s *Service) remoteKeyState(cfg Config, now time.Time) remoteKeyState {
	s.keyMu.Lock()
	f := s.keyFetches
	s.keyMu.Unlock()
	last, https := f.HTTP, false
	if f.HTTPS != nil && (last == nil || !f.HTTPS.At.Before(last.At)) {
		last, https = f.HTTPS, true
	}
	if last == nil || now.Sub(last.At) > keyFetchShown {
		return remoteKeyState{}
	}
	at := last.At
	st := remoteKeyState{At: &at, From: last.From, Client: last.Client, Refused: last.Refused, Recent: now.Sub(at) <= keyFetchRecent}
	st.NoKey = !https && st.Recent && last.Interval > 0 && last.Interval < keylessEvery
	addr := s.a.PublicURL()
	switch {
	case https:
		st.State = "https"
	case !strings.HasPrefix(last.Client, movingClient):
		st.State = "old"
	case !strings.HasPrefix(addr, "https://"):
		// Nothing to move to yet; it moves once the address is https.
		st.State = "moving"
	case cfg.SwitchedAt != nil && !at.After(cfg.SwitchedAt.Add(time.Minute)):
		st.State = "moving"
	default:
		// It was told the https address with this answer (or the refusal) and is still on plain http.
		st.State = "stuck"
	}
	return st
}

// remoteKeyProblem is the banner's warning when HTTPS only refuses the rendezvous server. It keeps the key it has, so
// remote sessions work until it restarts; after that it has none and refuses every one (an error).
func (s *Service) remoteKeyProblem(cfg Config, now time.Time) *problem {
	st := s.remoteKeyState(cfg, now)
	if !cfg.HTTPSOnly || !st.Refused || !st.Recent {
		return nil
	}
	sev, msg := "warning", "HTTPS only refuses ITKJ Remote's rendezvous server, which fetches its session key over plain http. It keeps the key it has, but once it restarts every remote session fails."
	if st.NoKey {
		sev, msg = "error", "HTTPS only refuses ITKJ Remote's rendezvous server, which fetches its session key over plain http and has none, so every remote session fails."
	}
	if st.State == "old" {
		msg += " Rebuild it with the current patches (it then moves to https on its own), or set ITKJ_SERVER_URL to " + s.a.PublicURL() + " in its .env and restart it."
	} else {
		msg += " It could not move to " + s.a.PublicURL() + " on its own: its log says why (docker compose logs hbbs)."
	}
	return &problem{sev, msg}
}
