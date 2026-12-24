package rmm

// Chocolatey for Business (docs/api/rmm.md, "Chocolatey for Business"): one Chocolatey license for every client, and
// the package sources Chocolatey should use (an organization's own repository, say, with the community repository
// turned off). The license and source passwords are sealed. Every Chocolatey job carries the current settings, added
// to the frame as it is sent (withChocoSettings), so nothing secret is stored with the job; the agent (0.1.35 and
// later) puts the license in place, installs Chocolatey's licensed extension, and sets the sources before it runs
// Chocolatey. Older agents ignore the settings.

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

const (
	chocoBizKey        = "choco_business"
	chocoBizLicenseKey = "choco_business.license"
	maxChocoSources    = 10
	maxChocoLicense    = 64 << 10
)

func chocoBizPasswordKey(name string) string { return "choco_business.source." + strings.ToLower(name) }

// chocoSettingKinds are the jobs that run Chocolatey and so carry its settings. Without them the job fails, apart from
// patch_scan: its Windows part goes on (windowsOnly).
var chocoSettingKinds = map[string]bool{"software_install": true, "software_uninstall": true, "software_upgrade": true,
	"software_replace": true, "patch_scan": true}

var chocoSourceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,49}$`)

// chocoSource is a package source as stored (the password apart) and shown.
type chocoSource struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Priority    int    `json:"priority"`
	Username    string `json:"username"`
	HasPassword bool   `json:"has_password"`
}

// chocoBusiness is the "choco_business" setting.
type chocoBusiness struct {
	Sources []chocoSource `json:"sources"`
	// Community keeps Chocolatey's community repository on; nil (never set) is on.
	Community *bool `json:"community"`
}

func (b chocoBusiness) community() bool { return b.Community == nil || *b.Community }

// chocoLicense is what a license file says about itself; the file itself stays sealed.
type chocoLicense struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Type    string     `json:"type"`
	Expires *time.Time `json:"expires"`
}

// parseChocoLicense checks that a file is a Chocolatey license (a signed <license> document) and reads what it says.
func parseChocoLicense(raw []byte) (*chocoLicense, error) {
	var doc struct {
		XMLName    xml.Name  `xml:"license"`
		ID         string    `xml:"id,attr"`
		Expiration string    `xml:"expiration,attr"`
		Type       string    `xml:"type,attr"`
		Name       string    `xml:"name"`
		Signature  *struct{} `xml:"Signature"`
	}
	if err := xml.NewDecoder(bytes.NewReader(raw)).Decode(&doc); err != nil {
		return nil, httpx.BadRequest("that is not a Chocolatey license file (chocolatey.license.xml): it is not valid XML")
	}
	if doc.Signature == nil {
		return nil, httpx.BadRequest("that is not a Chocolatey license file (chocolatey.license.xml): it has no signature")
	}
	lic := &chocoLicense{ID: clipText(doc.ID, 100), Name: clipText(strings.TrimSpace(doc.Name), 200), Type: clipText(doc.Type, 50)}
	for _, layout := range []string{"2006-01-02T15:04:05.9999999", time.RFC3339Nano, "2006-01-02"} {
		if t, err := time.Parse(layout, doc.Expiration); err == nil {
			lic.Expires = &t
			break
		}
	}
	return lic, nil
}

// validChocoSourceURL accepts http and https addresses (an organization's repository may be on its own network).
func validChocoSourceURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && len(s) <= 500 &&
		!strings.ContainsAny(s, " \t\r\n\"'")
}

func (m *module) loadChocoBusiness(ctx context.Context) (chocoBusiness, bool, error) {
	var b chocoBusiness
	set, err := m.a.GetSetting(ctx, chocoBizKey, &b)
	return b, set, err
}

func (m *module) chocoLicenseInfo(ctx context.Context) (*chocoLicense, error) {
	raw, err := m.a.GetSecret(ctx, chocoBizLicenseKey)
	if err != nil || raw == "" {
		return nil, err
	}
	return parseChocoLicense([]byte(raw))
}

// GET /rmm/choco/business: the license (what it says, never the file) and the sources (never their passwords).
// license_unreadable: a license is stored that does not open, so it has to be added again. problem: why Chocolatey is at
// a standstill (chocoProblem), or null.
func (m *module) getChocoBusiness(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	b, _, err := m.loadChocoBusiness(ctx)
	if err != nil {
		return err
	}
	lic, err := m.chocoLicenseInfo(ctx)
	unreadable := errors.Is(err, app.ErrSecretUnreadable)
	if err != nil && !unreadable {
		return err
	}
	if b.Sources == nil {
		b.Sources = []chocoSource{}
	}
	var problem *string
	if p := m.chocoProblem(ctx); p != "" {
		problem = &p
	}
	httpx.OK(w, map[string]any{"license": lic, "license_unreadable": unreadable, "problem": problem, "sources": b.Sources, "community": b.community()})
	return nil
}

// PUT /rmm/choco/business {sources: [{name, url, priority, username, password?}], community}: admin. A source's
// password is kept when password is left out, and cleared with "".
func (m *module) putChocoBusiness(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Sources []struct {
			Name     string  `json:"name"`
			URL      string  `json:"url"`
			Priority int     `json:"priority"`
			Username string  `json:"username"`
			Password *string `json:"password"`
		} `json:"sources"`
		Community *bool `json:"community"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if len(in.Sources) > maxChocoSources {
		return httpx.BadRequest(fmt.Sprintf("at most %d package sources", maxChocoSources))
	}
	old, _, err := m.loadChocoBusiness(ctx)
	if err != nil {
		return err
	}
	had := map[string]bool{}
	for _, s := range old.Sources {
		had[strings.ToLower(s.Name)] = s.HasPassword
	}
	next := chocoBusiness{Sources: []chocoSource{}, Community: in.Community}
	seen := map[string]bool{}
	passwords := map[string]*string{}
	for _, s := range in.Sources {
		s.Name, s.URL, s.Username = strings.TrimSpace(s.Name), strings.TrimSpace(s.URL), strings.TrimSpace(s.Username)
		key := strings.ToLower(s.Name)
		switch {
		case !chocoSourceName.MatchString(s.Name):
			return httpx.BadRequest("a source name is letters, digits, dots, dashes, and underscores (at most 50)")
		case key == "chocolatey" || key == "chocolatey.licensed":
			return httpx.BadRequest(s.Name + " is Chocolatey's own source; name yours differently")
		case seen[key]:
			return httpx.BadRequest("two sources are called " + s.Name)
		case !validChocoSourceURL(s.URL):
			return httpx.BadRequest("the address of " + s.Name + " must be an http or https address")
		case s.Priority < 0 || s.Priority > 100:
			return httpx.BadRequest("a source's priority is 0 to 100 (1 is tried first; 0 means no priority)")
		case len(s.Username) > 200 || strings.ContainsAny(s.Username, "\r\n\x00"):
			return httpx.BadRequest("the user name of " + s.Name + " is too long or has line breaks")
		case s.Password != nil && (len(*s.Password) > 200 || strings.ContainsAny(*s.Password, "\r\n\x00")):
			return httpx.BadRequest("the password of " + s.Name + " is too long or has line breaks")
		}
		seen[key] = true
		hasPassword := had[key]
		if s.Password != nil {
			hasPassword = *s.Password != ""
			passwords[key] = s.Password
		}
		next.Sources = append(next.Sources, chocoSource{Name: s.Name, URL: s.URL, Priority: s.Priority, Username: s.Username, HasPassword: hasPassword})
	}
	for key, p := range passwords {
		if err := m.a.SetSecret(ctx, chocoBizPasswordKey(key), *p); err != nil {
			return err
		}
	}
	// Passwords of sources that are gone.
	for key := range had {
		if !seen[key] {
			if err := m.a.SetSecret(ctx, chocoBizPasswordKey(key), ""); err != nil {
				return err
			}
		}
	}
	if err := m.a.SetSetting(ctx, chocoBizKey, next); err != nil {
		return err
	}
	var names []string
	for _, s := range next.Sources {
		names = append(names, s.Name+" ("+s.URL+")")
	}
	summary := "Chocolatey package sources: " + nonEmpty(strings.Join(names, ", "), "none")
	if !next.community() {
		summary += "; community repository off"
	}
	m.a.Audit(r, "update", "setting", chocoBizKey, 0, summary)
	httpx.OK(w, map[string]any{"sources": next.Sources, "community": next.community()})
	return nil
}

// PUT /rmm/choco/business/license {license: "<license ...>"}: admin. The file is sealed; the answer says what it is.
func (m *module) putChocoLicense(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		License string `json:"license"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if len(in.License) > maxChocoLicense {
		return httpx.BadRequest("that file is too large to be a Chocolatey license")
	}
	lic, err := parseChocoLicense([]byte(in.License))
	if err != nil {
		return err
	}
	if err := m.a.SetSecret(r.Context(), chocoBizLicenseKey, in.License); err != nil {
		return err
	}
	// The setting exists from now on, so devices are told about the license (and, once it is removed, to remove it).
	if b, set, err := m.loadChocoBusiness(r.Context()); err == nil && !set {
		_ = m.a.SetSetting(r.Context(), chocoBizKey, b)
	}
	m.a.Audit(r, "update", "setting", chocoBizKey, 0, "Chocolatey license added: "+nonEmpty(lic.Name, "unnamed")+" ("+nonEmpty(lic.Type, "type not stated")+")")
	httpx.OK(w, lic)
	return nil
}

// DELETE /rmm/choco/business/license: admin. Devices remove the license they were given.
func (m *module) deleteChocoLicense(w http.ResponseWriter, r *http.Request) error {
	if err := m.a.SetSecret(r.Context(), chocoBizLicenseKey, ""); err != nil {
		return err
	}
	m.a.Audit(r, "delete", "setting", chocoBizKey, 0, "Chocolatey license removed")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// chocoSettingsPayload is what a Chocolatey job carries to the agent: the license file and the sources with their
// passwords, opened. Nil when Chocolatey for Business was never set up, so agents keep Chocolatey as it is. A license
// or password that does not open is an unsendable: without these settings the agent would use whatever sources the
// device has, the community repository included.
func (m *module) chocoSettingsPayload(ctx context.Context) (map[string]any, error) {
	b, set, err := m.loadChocoBusiness(ctx)
	if err != nil || !set {
		return nil, err
	}
	lic, err := m.a.GetSecret(ctx, chocoBizLicenseKey)
	if errors.Is(err, app.ErrSecretUnreadable) {
		return nil, unsendable("the Chocolatey license could not be read; an administrator can upload it again under Administration > Chocolatey packages")
	}
	if err != nil {
		return nil, err
	}
	sources := []map[string]any{}
	for _, s := range b.Sources {
		src := map[string]any{"name": s.Name, "url": s.URL, "priority": s.Priority, "username": s.Username, "password": ""}
		if s.HasPassword {
			p, err := m.a.GetSecret(ctx, chocoBizPasswordKey(s.Name))
			if errors.Is(err, app.ErrSecretUnreadable) {
				return nil, unsendable("the password of the package source " + s.Name +
					" could not be read; an administrator can enter it again under Administration > Chocolatey packages")
			}
			if err != nil {
				return nil, err
			}
			src["password"] = p
		}
		sources = append(sources, src)
	}
	return map[string]any{"license": lic, "sources": sources, "community": b.community()}, nil
}

// chocoProblem is why Chocolatey jobs cannot be sent: a license or source password that does not open, with where to
// enter it again. "" when they can.
func (m *module) chocoProblem(ctx context.Context) string {
	_, err := m.chocoSettingsPayload(ctx)
	return chocoProblemText(err)
}

func chocoProblemText(err error) string {
	var refused unsendable
	switch {
	case err == nil:
		return ""
	case errors.As(err, &refused):
		return string(refused)
	}
	slog.Warn("look up the Chocolatey settings", "err", err)
	return "the Chocolatey license and package sources could not be looked up"
}

// withChocoSettings adds the Chocolatey settings to a job's payload as it is sent.
func withChocoSettings(payload json.RawMessage, settings map[string]any) json.RawMessage {
	return withPayloadKey(payload, "chocolatey", settings)
}

// windowsOnly limits a patch_scan, and the scan after a patch_install, to Windows updates: Windows updates do not wait
// for a Chocolatey license or password, and the agent does not ask the package sources the device happens to have.
// Agents up to 0.1.43 ignore it and ask those sources, as they do with every hourly inventory; ingestPatches leaves
// their answer out.
func windowsOnly(payload json.RawMessage) json.RawMessage {
	return withPayloadKey(payload, "windows_only", true)
}

func withPayloadKey(payload json.RawMessage, key string, value any) json.RawMessage {
	var p map[string]any
	if json.Unmarshal(payload, &p) != nil || p == nil {
		p = map[string]any{}
	}
	p[key] = value
	out, err := json.Marshal(p)
	if err != nil {
		return payload
	}
	return out
}
