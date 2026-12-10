package app

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"
)

// AddressKey is the setting that overrides KAJIGGER_PUBLIC_URL: the server address saved from Administration >
// HTTPS when an administrator switches the server to https (docs/https.md). Value: {"url": "https://..."}.
const AddressKey = "server.address"

type serverAddress struct {
	URL string `json:"url"`
}

// PublicURL is the base URL agents and browsers use to reach this server, without a trailing slash: the saved
// server address when there is one, else KAJIGGER_PUBLIC_URL.
func (a *App) PublicURL() string {
	if p := a.address.Load(); p != nil && *p != "" {
		return *p
	}
	return a.Cfg.PublicURL
}

// AddressOverridden reports whether the server address comes from the setting rather than the environment.
func (a *App) AddressOverridden() bool {
	p := a.address.Load()
	return p != nil && *p != ""
}

// LoadServerAddress reads the saved server address. A value that no longer passes NormalizeServerURL is ignored
// (KAJIGGER_PUBLIC_URL applies), so a bad row cannot take the server off the air.
func (a *App) LoadServerAddress(ctx context.Context) error {
	var s serverAddress
	if _, err := a.GetSetting(ctx, AddressKey, &s); err != nil {
		return err
	}
	v := ""
	if s.URL != "" {
		n, err := NormalizeServerURL(s.URL)
		if err != nil {
			slog.Warn("ignoring the saved server address", "err", err)
		} else {
			v = n
		}
	}
	if old := a.address.Load(); old == nil || *old != v {
		a.address.Store(&v)
	}
	return nil
}

// WatchServerAddress reloads the server address every 15 seconds, so a switch made on another server instance (or
// undone with "kajigger https off") applies here too.
func (a *App) WatchServerAddress(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := a.LoadServerAddress(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("reload server address", "err", err)
			}
		}
	}
}

// SaveServerAddress stores the server address; "" removes it so KAJIGGER_PUBLIC_URL applies again.
func (a *App) SaveServerAddress(ctx context.Context, raw string) error {
	v := ""
	if strings.TrimSpace(raw) != "" {
		n, err := NormalizeServerURL(raw)
		if err != nil {
			return err
		}
		v = n
	}
	if v == "" {
		if _, err := a.DB.Exec(ctx, `delete from settings where key = $1`, AddressKey); err != nil {
			return err
		}
	} else if err := a.SetSetting(ctx, AddressKey, serverAddress{URL: v}); err != nil {
		return err
	}
	a.address.Store(&v)
	return nil
}

// NormalizeServerURL checks a server base URL (http or https, a host, an optional port, nothing else) and returns
// it without a trailing slash and with the host in lower case.
func NormalizeServerURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Opaque != "" {
		return "", errors.New("the server address must be a web address such as https://rmm.example.com")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("the server address must not have a path, query, or user name")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("the server address has no host name")
	}
	if p := u.Port(); p != "" && !((u.Scheme == "https" && p == "443") || (u.Scheme == "http" && p == "80")) {
		host = net.JoinHostPort(host, p)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return u.Scheme + "://" + host, nil
}
