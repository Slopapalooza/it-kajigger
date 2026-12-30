// Command kajigger is the IT-Kajigger server: REST API, agent gateway, background workers, and the web UI.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // devices report IANA time zones; embed the database so schedules work in minimal containers

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"kajigger/internal/access"
	"kajigger/internal/accounting"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/billing"
	"kajigger/internal/branding"
	"kajigger/internal/clientexport"
	"kajigger/internal/config"
	"kajigger/internal/core"
	"kajigger/internal/db"
	"kajigger/internal/fields"
	"kajigger/internal/httpx"
	"kajigger/internal/jit"
	"kajigger/internal/netbox"
	"kajigger/internal/psa"
	"kajigger/internal/reports"
	"kajigger/internal/rmm"
	"kajigger/internal/serverhealth"
	"kajigger/internal/tlscert"
	"kajigger/internal/update"
	"kajigger/internal/updater"
	"kajigger/internal/vault"
	"kajigger/internal/version"
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, nil)))
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "updater": // the updater service (docs/self-update.md)
			os.Exit(updater.Main(os.Args[2:]))
		case "archive": // read a backup archive: a download or an off-host copy (docs/self-update.md)
			os.Exit(updater.ArchiveCommand(os.Args[2:]))
		case "release": // release signing tools for the release pipeline
			os.Exit(releaseCommand(os.Args[2:]))
		case "https": // "kajigger https off": undo a switch to https that locked administrators out (docs/https.md)
			os.Exit(httpsCommand(os.Args[2:]))
		case "setup-code": // show the code the first-run page asks for (docs/self-update.md, section 11)
			os.Exit(setupCodeCommand(os.Args[2:]))
		case "version":
			fmt.Println(version.Version)
			return
		}
	}
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		// Tell the updater, which rolls an update back when the new version's migrations fail.
		update.WriteServerInfo(cfg.UpdateDir, "", err)
		return err
	}
	v, err := vault.New(cfg.MasterKey)
	if err != nil {
		return err
	}
	a := &app.App{Cfg: cfg, DB: pool, Vault: v, Auth: &auth.Service{DB: pool}, Maint: app.NewMaintenance(pool)}
	// Cookies are Secure when the request came over https or the server address is https. Both can change while
	// the server runs (Administration > HTTPS).
	a.Auth.SecureFunc = func(r *http.Request) bool {
		return httpx.RequestIsHTTPS(r) || strings.HasPrefix(a.PublicURL(), "https://")
	}
	if err := a.LoadServerAddress(ctx); err != nil {
		return err
	}
	go a.WatchServerAddress(ctx)
	certs := tlscert.New(a)
	if err := certs.Load(ctx); err != nil {
		return err
	}
	go certs.Watch(ctx)
	if err := a.Maint.Load(ctx); err != nil {
		return err
	}
	go a.Maint.Watch(ctx)
	if err := a.LoadTimeZone(ctx); err != nil {
		return err
	}
	go a.WatchTimeZone(ctx)

	// Client addresses (audit log, sign-in limits) come from httpx.ClientIP, which believes forwarding headers
	// only from trusted proxies. chi's RealIP middleware is not used: it believes them from anyone.
	if cfg.TrustedProxies != nil {
		httpx.SetTrustedProxies(cfg.TrustedProxies)
	}
	httpx.SetClientIPHeader(cfg.ClientIPHeader)
	ui := newWebUI(cfg)
	r := chi.NewRouter()
	r.Use(middleware.Recoverer, securityHeaders, certs.Middleware, ui.stampBuild, update.MaintenanceGuard(a))
	// ACME http-01 answers (and the reachability probe), on plain http and https.
	r.Get("/.well-known/acme-challenge/{token}", certs.ServeChallenge)

	// Technician API.
	r.Route("/api/v1", func(api chi.Router) {
		api.Use(a.Auth.Middleware)
		priv := api.With(auth.Require, access.Middleware(pool))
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
		branding.Mount(api, priv, a)
		update.Mount(api, priv, a)
		serverhealth.Mount(priv, a)
		tlscert.Mount(priv, certs)
		api.NotFound(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"error":"not found","code":"not_found"}`, http.StatusNotFound)
		})
	})
	// Endpoint agent API (enrollment, WebSocket gateway, downloads). Agents authenticate with device keys.
	r.Route("/agent/v1", func(ag chi.Router) { rmm.MountAgent(ag, a) })
	// What the ITKJ Remote module and the rendezvous server call (no sign-in; see docs/api/rmm.md).
	r.Route("/remote/v1", func(rm chi.Router) { rmm.MountRemote(rm, a) })
	// The guest page and its API (guest remote access, docs/api/rmm.md "Guest links"): public, no sign-in, and nothing of
	// the technician app, so a reverse proxy can publish /guest/ on its own.
	r.Route("/guest", func(g chi.Router) {
		g.Route("/v1", func(gv chi.Router) { rmm.MountGuest(gv, a) })
		g.Get("/*", ui.serveGuest)
	})
	// The support page and the calls of ITKJ Remote Support (remote support with a code, docs/api/rmm.md "Remote
	// support"): public, no sign-in, and nothing of the technician app, so a reverse proxy can publish /support/ alone.
	r.Route("/support", func(sp chi.Router) {
		sp.Route("/v1", func(sv chi.Router) { rmm.MountSupport(sv, a) })
		sp.Get("/*", ui.serveSupport)
	})

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := pool.Ping(r.Context()); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	r.NotFound(notFoundOrUI(ui))

	// After a restore from a backup, move what agents check against replays past the backup before serving them.
	update.AfterRestore(ctx, a)
	// A server without accounts gets its setup code, which goes to the log.
	a.PrepareSetup(ctx)

	// Background workers (scheduler, offline detection, expiry checks) stop when ctx is canceled.
	if cfg.Workers {
		rmm.StartWorkers(ctx, a)
		jit.StartWorkers(ctx, a)
		psa.StartWorkers(ctx, a)
		clientexport.StartWorkers(ctx, a)
		billing.StartWorkers(ctx, a)
		accounting.StartWorkers(ctx, a)
		update.StartWorkers(ctx, a)
		certs.StartWorkers(ctx)
	} else {
		slog.Warn("background workers are off (KAJIGGER_WORKERS=off)")
	}

	srv := newServer(cfg.Listen, r)
	// The https listener (Administration > HTTPS) serves the same routes with the active certificate. It runs even
	// before there is a certificate (on a self-signed stand-in), so the port 443 check and the reachability probe
	// work for the first order. Handshake noise from scanners stays out of the log.
	var tlsSrv *http.Server
	if cfg.TLSListen != "" {
		tlsSrv = newServer(cfg.TLSListen, r)
		tlsSrv.TLSConfig, tlsSrv.ErrorLog = certs.TLSConfig(), quietTLSLog()
	}
	servers := []*http.Server{srv}
	if tlsSrv != nil {
		servers = append(servers, tlsSrv)
	}
	drained := drainOnCancel(ctx, 10*time.Second, servers...)
	slog.Info("IT-Kajigger listening", "addr", cfg.Listen, "tls_addr", cfg.TLSListen, "public_url", a.PublicURL(), "version", version.Version)
	update.WriteServerInfo(cfg.UpdateDir, db.LatestMigration(), nil)
	if tlsSrv != nil {
		go func() {
			if err := tlsSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				// The plain http listener keeps the server reachable (and fixable); the https one only logs.
				slog.Error("https listener stopped", "addr", cfg.TLSListen, "err", err)
			}
		}()
	}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	// ListenAndServe returns as soon as shutdown starts; let requests in flight finish (up to 10 seconds) before the
	// database pool closes and the process exits.
	<-drained
	return nil
}

// newServer is a listener's server: the plain http one and the https one take requests the same way. Bodies have a
// deadline and a small size limit until the caller has shown a credential (httpx.GuardBodies). There is no ReadTimeout or
// WriteTimeout: agent WebSockets, long polls, and uploads over slow lines take their time. IdleTimeout closes kept-alive
// connections that sit unused.
func newServer(addr string, routes http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: httpx.GuardBodies(routes), ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		// The UI loads only its own code plus Stripe.js on the public invoice page. frame-src also names the
		// ITKJ Remote Viewer's link scheme: the Remote control dialog opens the viewer by pointing a hidden frame
		// at the launch link, and without the scheme here the browser drops that navigation without a word.
		if r.URL.Path == "/guest" || strings.HasPrefix(r.URL.Path, "/guest/") {
			// The guest page has a stricter policy of its own (rmm.GuestPageCSP).
			rmm.GuestHeaders(h)
		} else if r.URL.Path == "/support" || strings.HasPrefix(r.URL.Path, "/support/") {
			// So does the support page (rmm.SupportPageCSP).
			rmm.SupportHeaders(h)
		} else {
			// Every other response carries the app's policy, JSON and downloads included: it is harmless there, and
			// a handler that serves a file sets its own stricter one after this.
			h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' https://js.stripe.com; "+
				"frame-src https://js.stripe.com https://hooks.stripe.com https://*.stripe.com "+rmm.RemoteViewerScheme+":; connect-src 'self' https://api.stripe.com https://*.stripe.com; "+
				"img-src 'self' data: blob: https://*.stripe.com; style-src 'self' 'unsafe-inline'; font-src 'self' data:; "+
				"object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		}
		next.ServeHTTP(w, r)
	})
}

// apiPrefixes are the paths of machine interfaces: an unrouted path under them answers 404, never the web UI.
var apiPrefixes = []string{"/api/", "/agent/", "/remote/"}

// notFoundOrUI serves the web UI for client-side routes and a plain 404 for unrouted paths under the API prefixes.
func notFoundOrUI(ui http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, p := range apiPrefixes {
			if r.URL.Path == strings.TrimSuffix(p, "/") || strings.HasPrefix(r.URL.Path, p) {
				http.Error(w, `{"error":"not found","code":"not_found"}`, http.StatusNotFound)
				return
			}
		}
		ui.ServeHTTP(w, r)
	}
}

// drainOnCancel shuts every server down when ctx is canceled, letting requests in flight finish for up to grace.
// The channel closes only when all of them are done: after a move to https the plain http listener is usually idle
// and returns at once, while the https one may still be answering.
func drainOnCancel(ctx context.Context, grace time.Duration, servers ...*http.Server) <-chan struct{} {
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), grace)
		defer cancel()
		var wg sync.WaitGroup
		for _, s := range servers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = s.Shutdown(shutdown)
			}()
		}
		wg.Wait()
	}()
	return drained
}
