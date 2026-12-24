package accounting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

// The IDs in links, mappings, and sync records mean something only in the company they came from; in another company
// the same ID is another customer or account. So the company they belong to is kept with them by its own ID
// (QuickBooks Online: the realm, Xero: the organization, QuickBooks Desktop: the company file), also while
// disconnected. When another company connects, nothing is sent to it until the administrator decides: start with new
// links, or cancel and stay with the company they have.

const (
	keyCompanies  = "accounting.companies"   // by provider: the company its links, mappings, and records belong to
	keyNewCompany = "accounting.new_company" // another company that connected and waits for a decision
	keyNewToken   = "accounting.new_token"   // that company's authorization
)

// company is a company in the accounting system.
type company struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Files are other paths of the same QuickBooks Desktop company file: it was moved, or another PC opens it.
	Files []string `json:"files,omitempty"`
}

func (c *company) is(id string) bool {
	same := func(s string) bool { return strings.EqualFold(s, id) }
	return same(c.ID) || slices.ContainsFunc(c.Files, same)
}

// newCompany is a company that connected and is not the one the links belong to.
type newCompany struct {
	Provider string    `json:"provider"`
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	FoundAt  time.Time `json:"found_at"`
	FoundBy  string    `json:"found_by"` // who connected it; "" for the Web Connector
	// CanKeep: it can be the company the links belong to, because that one is not known (it was disconnected before
	// its ID was kept) or is a QuickBooks Desktop file that can have moved.
	CanKeep bool   `json:"can_keep"`
	token   string // the authorization
}

// storer is the pool or a transaction.
type storer interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// putSettings stores settings in one transaction with what else is done in it.
func putSettings(ctx context.Context, tx pgx.Tx, values map[string]any) error {
	for key, v := range values {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into settings(key, value, updated_at) values($1, $2::text::jsonb, now())
			on conflict (key) do update set value = excluded.value, updated_at = now()`, key, string(raw)); err != nil {
			return err
		}
	}
	return nil
}

func putSecret(ctx context.Context, a *app.App, tx pgx.Tx, key, value string) error {
	enc, err := a.Vault.Seal(value)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `insert into settings(key, value_enc, updated_at) values($1, $2, now())
		on conflict (key) do update set value_enc = excluded.value_enc, updated_at = now()`, key, enc)
	return err
}

// putCompany keeps the company a provider's links belong to.
func putCompany(ctx context.Context, db storer, provider string, c company) error {
	raw, err := json.Marshal(map[string]company{provider: c})
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into settings(key, value, updated_at) values($1, $2::text::jsonb, now())
			on conflict (key) do update set value = coalesce(settings.value, '{}') || excluded.value, updated_at = now()`, keyCompanies, string(raw))
		return err
	})
}

// linkedCompany returns the company the provider's links belong to, or nil when it is not known. A connection made
// before the company was kept teaches it here.
func (m *module) linkedCompany(ctx context.Context, provider string, conn *Connection) (*company, error) {
	all := map[string]company{}
	if _, err := m.a.GetSetting(ctx, keyCompanies, &all); err != nil {
		return nil, err
	}
	if c, ok := all[provider]; ok && c.ID != "" {
		return &c, nil
	}
	if (provider != "qbo" && provider != "xero") || conn.TenantID == "" {
		return nil, nil
	}
	c := company{ID: conn.TenantID, Name: conn.Company}
	return &c, putCompany(ctx, m.a.DB, provider, c)
}

// hasLinks reports whether anything here holds IDs of the provider's company.
func (m *module) hasLinks(ctx context.Context, cfg *Settings) (bool, error) {
	if len(cfg.Map) > 0 {
		return true, nil
	}
	var ok bool
	err := m.a.DB.QueryRow(ctx, `select exists (select 1 from accounting_sync where provider = $1 and (external_id is not null or sending_at is not null))`,
		cfg.Provider).Scan(&ok)
	return ok, err
}

// waitingCompany returns the company that waits for a decision, or nil.
func (m *module) waitingCompany(ctx context.Context, provider string) (*newCompany, error) {
	n := &newCompany{}
	if ok, err := m.a.GetSetting(ctx, keyNewCompany, n); err != nil || !ok || n.ID == "" || n.Provider != provider {
		return nil, err
	}
	return n, nil
}

// askAboutCompany keeps a company that connected until the administrator decides. The connection in use stays as it is.
func (m *module) askAboutCompany(ctx context.Context, n *newCompany) error {
	return pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if err := putSettings(ctx, tx, map[string]any{keyNewCompany: n}); err != nil {
			return err
		}
		return putSecret(ctx, m.a, tx, keyNewToken, n.token)
	})
}

// forgetNewCompany drops a company that waits for a decision, with its authorization.
func (m *module) forgetNewCompany(ctx context.Context) error {
	_, err := m.a.DB.Exec(ctx, `delete from settings where key in ($1, $2)`, keyNewCompany, keyNewToken)
	return err
}

// useCompany makes n the connected company. keep: it is the company the links belong to, so everything stays.
// Otherwise the links, mappings, lists, and sync records of the earlier company are removed in the same transaction,
// and with confirmDate the first date to send must be confirmed again, so nothing is sent before the setup is done
// for the new company. Clients and vendors that are never sent stay that way.
func (m *module) useCompany(ctx context.Context, n *newCompany, keep, confirmDate bool) error {
	if !keep {
		unlock, err := m.lockPass(ctx)
		if err != nil {
			return err
		}
		defer unlock()
	}
	cfg, err := loadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	if cfg.Provider != n.Provider {
		return httpx.Conflict("the accounting system changed; reload the page")
	}
	conn, err := loadConnection(ctx, m.a)
	if err != nil {
		return err
	}
	known, err := m.linkedCompany(ctx, n.Provider, conn)
	if err != nil {
		return err
	}
	// "Create new" decisions of a setup that never had a company are not about another one.
	keepCreate := known == nil && !confirmDate
	c := company{ID: n.ID, Name: n.Name}
	if n.Provider == "qbd" {
		if keep && known != nil {
			c = *known
			if !known.is(n.ID) {
				c.Files = append(c.Files, n.ID)
			}
		}
		conn.QBDRefresh = conn.QBDRefresh || !keep
	} else {
		conn.TenantID, conn.Company, conn.ConnectedAt, conn.ConnectedBy = n.ID, n.Name, &n.FoundAt, n.FoundBy
	}
	conn.LastError = ""
	return pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		values := map[string]any{keyConnection: conn}
		if !keep {
			if _, err := tx.Exec(ctx, `delete from accounting_sync where provider = $1
				and not (entity in ('client', 'vendor') and (status = 'skipped' or ($2 and status = 'create')))`, n.Provider, keepCreate); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `delete from accounting_catalog where provider = $1`, n.Provider); err != nil {
				return err
			}
			cfg.Map = map[string]Ref{}
			if confirmDate {
				cfg.SyncFrom = ""
			}
			values[keySettings] = cfg
		}
		if err := putSettings(ctx, tx, values); err != nil {
			return err
		}
		if err := putCompany(ctx, tx, n.Provider, c); err != nil {
			return err
		}
		if n.Provider != "qbd" {
			if err := putSecret(ctx, m.a, tx, keyToken, n.token); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `delete from settings where key in ($1, $2)`, keyNewCompany, keyNewToken)
		return err
	})
}

// lockPass keeps sync passes away, on every server, until the returned function runs. A pass that is running gets a
// few seconds to finish.
func (m *module) lockPass(ctx context.Context) (func(), error) {
	conn, err := m.a.DB.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	for try := 0; ; try++ {
		var got bool
		if err := conn.QueryRow(ctx, `select pg_try_advisory_lock($1)`, passLock).Scan(&got); err != nil {
			conn.Release()
			return nil, err
		}
		if got {
			return func() {
				_, _ = conn.Exec(context.WithoutCancel(ctx), `select pg_advisory_unlock($1)`, passLock)
				conn.Release()
			}, nil
		}
		if try == 25 {
			conn.Release()
			return nil, httpx.Conflict("a sync is running; try again in a minute")
		}
		select {
		case <-ctx.Done():
			conn.Release()
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// arrived handles a company the administrator just connected. It reports true when that company waits for a decision
// instead of being used.
func (m *module) arrived(ctx context.Context, cfg *Settings, n *newCompany) (bool, error) {
	conn, err := loadConnection(ctx, m.a)
	if err != nil {
		return false, err
	}
	known, err := m.linkedCompany(ctx, cfg.Provider, conn)
	if err != nil {
		return false, err
	}
	if known != nil && known.is(n.ID) {
		return false, m.useCompany(ctx, n, true, false)
	}
	links, err := m.hasLinks(ctx, cfg)
	if err != nil {
		return false, err
	}
	if !links { // nothing belongs to another company
		return false, m.useCompany(ctx, n, false, false)
	}
	n.CanKeep = known == nil
	return true, m.askAboutCompany(ctx, n)
}

// checkCompany refuses to use a connection to another company than the one the links belong to.
func (m *module) checkCompany(ctx context.Context, provider string, conn *Connection) error {
	known, err := m.linkedCompany(ctx, provider, conn)
	if err != nil {
		return err
	}
	if known != nil && !known.is(conn.TenantID) {
		name, linked := conn.Company, known.Name
		if strings.EqualFold(name, linked) {
			name, linked = name+" ("+conn.TenantID+")", linked+" ("+known.ID+")"
		}
		return &httpx.Error{Status: http.StatusConflict, Code: "other_company",
			Message: fmt.Sprintf("the connection is to %s, but the links and mappings belong to %s; connect again to choose what to do", name, linked)}
	}
	return nil
}

// otherFile says how the open QuickBooks Desktop company file differs from the one the links belong to. It names both by
// their full paths: the usual case is the same file by another path, which has the same name.
func otherFile(open *newCompany, linked *company) string {
	if strings.EqualFold(open.Name, linked.Name) {
		return fmt.Sprintf("QuickBooks Desktop has %s open by another path: %s. The accounting links belong to %s. It can be the same file (a mapped drive, a share, or another PC) or a copy.",
			open.Name, open.ID, linked.ID)
	}
	return fmt.Sprintf("QuickBooks Desktop has the company file %s open, but the accounting links belong to %s.", open.ID, linked.ID)
}

// checkFile decides whether the session may go on with the company file QuickBooks Desktop has open. The first file
// ever seen is the one the links belong to. Any other one waits for the administrator, and nothing is sent to it.
func (m *module) checkFile(ctx context.Context, s *qbdSession, file string) error {
	file = strings.TrimSpace(file)
	if file == "" || strings.EqualFold(file, s.file) {
		return nil
	}
	known, err := m.linkedCompany(ctx, "qbd", &Connection{})
	if err != nil {
		return err
	}
	name := file[strings.LastIndexAny(file, `\/`)+1:]
	n := &newCompany{Provider: "qbd", ID: file, Name: name, FoundAt: time.Now(), CanKeep: true}
	waiting, err := m.waitingCompany(ctx, "qbd")
	if err != nil {
		return err
	}
	switch {
	case known == nil:
		err = putCompany(ctx, m.a.DB, "qbd", company{ID: file, Name: name})
	case !known.is(file):
		cfg, err := loadSettings(ctx, m.a)
		if err != nil {
			return err
		}
		links, err := m.hasLinks(ctx, cfg)
		if err != nil {
			return err
		}
		if !links { // nothing belongs to the earlier file
			if err := m.useCompany(ctx, n, false, false); err != nil {
				return err
			}
			s.catalog = true
			break
		}
		if waiting == nil || !strings.EqualFold(waiting.ID, file) {
			if err := m.askAboutCompany(ctx, n); err != nil {
				return err
			}
			m.a.LogActivity(ctx, app.Activity{Kind: "accounting.other_company", Severity: "warning",
				Message: otherFile(n, known) + " Nothing is sent to it until you decide under Administration > Accounting, or open the earlier file again."})
		}
		return errors.New(otherFile(n, known) + " Nothing was sent. Open the earlier file again, or decide in IT-Kajigger under Administration > Accounting")
	case waiting != nil: // the company file is back
		err = m.forgetNewCompany(ctx)
	}
	if err != nil {
		return err
	}
	s.file = file
	return nil
}

// POST /accounting/company {id, action}: decides about the company that waits. id is the one the page showed.
//
//   - new_links: use it, and start with new links and mappings
//   - same_company: it is the company the links belong to; keep them (only when can_keep)
//   - cancel: do not use it; the links and any connection stay as they are
func (m *module) decideCompany(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	// Not tied to the request: a closed tab must not leave this half done.
	ctx := context.WithoutCancel(r.Context())
	cfg, err := loadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	n, err := m.waitingCompany(ctx, cfg.Provider)
	if err != nil {
		return err
	}
	if n == nil || n.ID != in.ID {
		return httpx.Conflict("this was decided already, or another company connected; reload the page")
	}
	system := providerName(cfg.Provider)
	switch in.Action {
	case "cancel":
		if err := m.forgetNewCompany(ctx); err != nil {
			return err
		}
		m.a.Audit(r, "disconnect", "accounting", cfg.Provider, 0, "Did not connect "+system+" to "+n.Name)
		return m.status(w, r)
	case "new_links", "same_company":
	default:
		return httpx.BadRequest("action is new_links, same_company, or cancel")
	}
	keep := in.Action == "same_company"
	if keep && !n.CanKeep {
		return httpx.BadRequest(n.Name + " is not the company the links belong to")
	}
	if cfg.Provider != "qbd" {
		if n.token, err = m.a.GetSecret(ctx, keyNewToken); err != nil {
			return err
		}
	}
	if err := m.useCompany(ctx, n, keep, true); err != nil {
		return err
	}
	what := "with new links and mappings"
	if keep {
		what = "and kept the links and mappings"
	}
	m.a.Audit(r, "connect", "accounting", cfg.Provider, 0, "Connected "+system+": "+n.Name+", "+what)
	if cfg.Provider == "qbd" {
		sessions.Lock() // a session that is running belongs to the earlier decision
		sessions.m = map[string]*qbdSession{}
		sessions.Unlock()
	} else {
		m.readLists(ctx)
	}
	return m.status(w, r)
}

// checkPageCompany refuses settings from a page that was loaded for another company: its mappings hold that company's
// IDs. No ID: the caller did not say, or the page had no company yet.
func (m *module) checkPageCompany(ctx context.Context, provider string, conn *Connection, id *string) error {
	if id == nil || *id == "" {
		return nil
	}
	known, err := m.linkedCompany(ctx, provider, conn)
	if err != nil {
		return err
	}
	if known != nil && known.ID != *id {
		return httpx.Conflict("another company was connected since this page was loaded; reload it")
	}
	return nil
}
