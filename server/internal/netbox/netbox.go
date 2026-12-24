// Package netbox proxies the NetBox REST API, scoped per client by tenant.
//
// NetBox stays the source of truth: nothing is copied locally except the tenant mapping on the clients row.
// Every object type the UI can browse is declared once in the registry (registry.go); routing, tenant
// scoping, and the navigation all derive from it.
package netbox

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

type module struct{ a *app.App }

// Mount registers NetBox integration routes.
func Mount(pub, priv chi.Router, a *app.App) {
	m := &module{a: a}

	priv.Get("/netbox/config", httpx.H(m.getConfig))
	priv.With(auth.RequireAdmin).Put("/netbox/config", httpx.H(m.putConfig))
	priv.Post("/netbox/test", httpx.H(m.testConnection))
	priv.Get("/netbox/registry", httpx.H(m.getRegistry))
	priv.Get("/netbox/meta/{app}/{model}", httpx.H(m.getMeta))

	priv.Get("/netbox/tenants", httpx.H(m.listTenants))
	priv.With(auth.RequireAdmin).Post("/netbox/sync-tenants", httpx.H(m.syncTenants))
	priv.Post("/clients/{id}/netbox/link", httpx.H(m.linkClient))
	priv.Delete("/clients/{id}/netbox/link", httpx.H(m.unlinkClient))
	priv.Get("/clients/{id}/netbox/summary", httpx.H(m.summary))
	priv.Get("/clients/{id}/netbox/search", httpx.H(m.search))

	// Generic object routes: client-scoped (tenant enforced) and global (shared catalog, cross-client views).
	for _, clientScoped := range []bool{true, false} {
		base := "/netbox/o/{app}/{model}"
		if clientScoped {
			base = "/clients/{id}" + base
		}
		priv.Get(base, httpx.H(m.listObjects(clientScoped)))
		priv.Post(base, httpx.H(m.createObject(clientScoped)))
		priv.Get(base+"/{nbid}", httpx.H(m.getObject(clientScoped)))
		priv.Patch(base+"/{nbid}", httpx.H(m.updateObject(clientScoped)))
		priv.Delete(base+"/{nbid}", httpx.H(m.deleteObject(clientScoped)))
	}
	priv.Get("/clients/{id}/netbox/o/{app}/{model}/{nbid}/{action}", httpx.H(m.objectAction))
	priv.Post("/clients/{id}/netbox/o/{app}/{model}/{nbid}/{action}", httpx.H(m.objectAction))
}

// ---------------------------------------------------------------- configuration

func (m *module) configView(r *http.Request) (map[string]any, error) {
	cfg, token, err := loadConfig(r.Context(), m.a)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"url": cfg.URL, "has_token": token != "", "verify_tls": cfg.VerifyTLS,
		"configured": cfg.URL != "" && token != "", "public_url": cfg.PublicURL,
	}, nil
}

func (m *module) getConfig(w http.ResponseWriter, r *http.Request) error {
	v, err := m.configView(r)
	if err != nil {
		return err
	}
	httpx.OK(w, v)
	return nil
}

// cleanBaseURL validates a NetBox base URL and strips a trailing slash or "/api".
func cleanBaseURL(raw, what string) (string, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return "", nil
	}
	s = strings.TrimSuffix(s, "/api")
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", httpx.BadRequest(what + " must be an http:// or https:// address such as https://netbox.example.com")
	}
	return s, nil
}

// sameOrigin reports whether two NetBox base URLs name the same scheme, host, and port: the stored API token is sent
// only there unless an administrator enters it again.
func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil || ua.Host == "" || ub.Host == "" {
		return false
	}
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		return map[string]string{"http": "80", "https": "443"}[strings.ToLower(u.Scheme)]
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Hostname(), ub.Hostname()) && port(ua) == port(ub)
}

// msgTokenForNewHost refuses to send the stored token to a NetBox address other than the one it was saved for.
const msgTokenForNewHost = "enter the API token again: the saved token is sent only to the NetBox address (scheme, host, and port) it was saved for"

// hostOf returns the host (and port, when given) of a base URL, for the audit log.
func hostOf(base string) string {
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		return u.Host
	}
	return base
}

func (m *module) putConfig(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		URL       string  `json:"url"`
		Token     *string `json:"token"`
		VerifyTLS *bool   `json:"verify_tls"`
		PublicURL string  `json:"public_url"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	base, err := cleanBaseURL(in.URL, "url")
	if err != nil {
		return err
	}
	public, err := cleanBaseURL(in.PublicURL, "public_url")
	if err != nil {
		return err
	}
	cfg := Config{URL: base, PublicURL: public, VerifyTLS: in.VerifyTLS == nil || *in.VerifyTLS}
	ctx := r.Context()
	newToken := in.Token != nil && strings.TrimSpace(*in.Token) != ""
	if base != "" && !newToken {
		saved, token, err := loadConfig(ctx, m.a)
		if err != nil {
			return err
		}
		if token != "" && !sameOrigin(base, saved.URL) {
			return &httpx.Error{Status: http.StatusBadRequest, Code: "netbox_token_required", Message: msgTokenForNewHost,
				Fields: map[string]any{"token": []string{"Enter the API token for the new address."}}}
		}
	}
	if err := m.a.SetSetting(ctx, settingKey, cfg); err != nil {
		return err
	}
	// An omitted or empty token keeps the stored one. Removing the URL removes the token with it.
	switch {
	case base == "":
		err = m.a.SetSecret(ctx, secretKey, "")
	case in.Token != nil && strings.TrimSpace(*in.Token) != "":
		err = m.a.SetSecret(ctx, secretKey, strings.TrimSpace(*in.Token))
	}
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "setting", settingKey, 0, "Updated NetBox integration settings")
	view, err := m.configView(r)
	if err != nil {
		return err
	}
	view["warning"] = ""
	if c, err := NewClient(ctx, m.a); err == nil {
		view["warning"] = c.savedWarning(ctx)
	}
	httpx.OK(w, view)
	return nil
}

// testConnection checks the saved settings against /api/status/. Administrators may send
// {url, token, verify_tls} to try values before saving them (an empty token means the stored one).
func (m *module) testConnection(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		URL       string `json:"url"`
		Token     string `json:"token"`
		VerifyTLS *bool  `json:"verify_tls"`
	}
	if data, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20)); len(strings.TrimSpace(string(data))) > 0 {
		if err := json.Unmarshal(data, &in); err != nil {
			return httpx.BadRequest("invalid JSON: " + err.Error())
		}
	}
	ctx := r.Context()
	fail := func(msg string) error {
		httpx.OK(w, map[string]any{"ok": false, "netbox_version": nil, "error": msg, "warning": ""})
		return nil
	}
	var c *Client
	if in.URL != "" || in.Token != "" || in.VerifyTLS != nil {
		// Trying unsaved values would send the stored token to a caller-chosen host, so it is admin-only.
		if u := auth.From(ctx); u == nil || !u.IsAdmin() {
			return httpx.Forbidden("administrator role required to test unsaved settings")
		}
		cfg, token, err := loadConfig(ctx, m.a)
		if err != nil {
			return err
		}
		saved := cfg.URL
		if in.URL != "" {
			if cfg.URL, err = cleanBaseURL(in.URL, "url"); err != nil {
				return err
			}
		}
		if strings.TrimSpace(in.Token) != "" {
			token = strings.TrimSpace(in.Token)
		} else if token != "" && cfg.URL != "" && !sameOrigin(cfg.URL, saved) {
			return fail(msgTokenForNewHost)
		}
		if in.VerifyTLS != nil {
			cfg.VerifyTLS = *in.VerifyTLS
		}
		if cfg.URL == "" || token == "" {
			return fail("a NetBox URL and API token are required")
		}
		c = newClient(cfg, token)
		defer c.hc.CloseIdleConnections()
	} else {
		var err error
		if c, err = NewClient(ctx, m.a); err != nil {
			if errors.Is(err, ErrNotConfigured) {
				return fail("the NetBox integration is not configured")
			}
			return err
		}
	}
	version, err := c.Status(ctx)
	outcome := "it answered"
	if err != nil {
		outcome = "it failed"
	}
	m.a.Audit(r, "test", "setting", settingKey, 0, "Tested the NetBox connection to "+hostOf(c.base)+": "+outcome)
	if err != nil {
		if he, ok := httpErr(err).(*httpx.Error); ok {
			return fail(he.Message)
		}
		return err
	}
	httpx.OK(w, map[string]any{"ok": true, "netbox_version": version, "error": nil, "warning": versionWarning(version)})
	return nil
}

// ---------------------------------------------------------------- registry

func (m *module) getRegistry(w http.ResponseWriter, r *http.Request) error {
	// GlobalOpen tells the UI whether this technician may open the type outside a client: a technician limited to
	// some clients sees only the shared catalog there.
	type entry struct {
		ObjectType
		GlobalOpen bool `json:"global_open"`
	}
	type navGroup struct {
		Name  string  `json:"name"`
		Items []entry `json:"items"`
	}
	limited := access.Limited(r)
	out := make([]navGroup, 0, len(groups))
	for _, g := range groups {
		items := make([]entry, 0, len(g.Items))
		for _, t := range g.Items {
			items = append(items, entry{t, !limited || (t.Scope == ScopeGlobal && access.NetBoxShared(t.Endpoint))})
		}
		out = append(out, navGroup{Name: g.Name, Items: items})
	}
	httpx.OK(w, map[string]any{"groups": out})
	return nil
}
