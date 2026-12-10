package main

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"os"
	"strings"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/config"
	"kajigger/internal/db"
)

// httpsCommand is `kajigger https off`: it undoes a switch to https from the command line, for when the https
// address stopped working and administrators cannot reach Administration > HTTPS (docs/https.md). In Docker:
//
//	docker compose exec kajigger /app/kajigger https off
//
// The server address goes back to KAJIGGER_PUBLIC_URL, browsers are no longer redirected, and plain http is
// accepted again. Certificates are kept. Running servers pick the change up within 15 seconds.
func httpsCommand(args []string) int {
	if len(args) != 1 || args[0] != "off" {
		fmt.Fprintln(os.Stderr, "usage: kajigger https off")
		return 2
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `delete from settings where key = $1`, app.AddressKey); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if _, err := pool.Exec(ctx, `update settings set value = value || '{"redirect": false, "https_only": false, "hsts": false, "switched_at": null}'::jsonb,
		updated_at = now() where key = 'https.config'`); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Printf("The server address is %s again (KAJIGGER_PUBLIC_URL). Browsers are no longer sent to https, and plain http is accepted.\n", cfg.PublicURL)
	fmt.Println("Browsers that were told to use https (HSTS) keep doing so for this host name until it expires; use the IP address or another name meanwhile.")
	return 0
}

// quietTLSLog is the https listener's error log: handshake failures (scanners, clients that do not trust a
// certificate, the stand-in certificate) are debug noise; anything else is a warning.
func quietTLSLog() *log.Logger {
	return log.New(tlsLogWriter{}, "", 0)
}

type tlsLogWriter struct{}

func (tlsLogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if strings.Contains(msg, "TLS handshake error") {
		slog.Debug("https", "msg", msg)
	} else {
		slog.Warn("https", "msg", msg)
	}
	return len(p), nil
}
