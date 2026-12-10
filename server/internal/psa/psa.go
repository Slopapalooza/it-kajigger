// Package psa implements the service desk and documentation modules: contacts, vendors, tickets, the knowledge
// base, files, credentials, domains, certificates, and software licenses.
package psa

import (
	"context"
	"net/http"
	"sync"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/crud"
	cfields "kajigger/internal/fields"
	"kajigger/internal/httpx"
)

type module struct {
	a *app.App

	// Resources that also have custom endpoints, which need the same row shape as the generated ones.
	domains      *crud.Resource
	certificates *crud.Resource
	software     *crud.Resource

	// Microsoft Graph clients per mailbox (their tokens are reused), and endpoints replaced in tests.
	graphMu       sync.Mutex
	graphs        map[int64]cachedGraph
	graphTokenURL string
	graphBaseURL  string
}

func newModule(a *app.App) *module {
	m := &module{a: a}
	m.domains = m.domainResource()
	m.certificates = m.certificateResource()
	m.software = m.softwareResource()
	return m
}

// Mount registers PSA routes. pub needs no sign-in; priv requires a signed-in technician.
func Mount(pub, priv chi.Router, a *app.App) {
	m := newModule(a)

	priv.Route("/contacts", func(r chi.Router) {
		m.contactResource().Mount(r, a)
		r.Post("/{id}/portal-invite", httpx.H(m.portalInvite))
		cfields.Owner{Entity: cfields.Contact, ClientOf: m.contactClient}.Mount(r, a, "/{id}")
	})
	m.mountPortal(pub)
	priv.Route("/vendors", func(r chi.Router) { m.vendorResource().Mount(r, a) })
	priv.Route("/folders", func(r chi.Router) { m.folderResource().Mount(r, a) })

	priv.Route("/tickets", func(r chi.Router) {
		m.ticketRoutes(r)
		cfields.Owner{Entity: cfields.Ticket, ClientOf: m.ticketClient, Writable: m.ticketWritable}.Mount(r, a, "/{id}")
	})
	priv.Route("/documents", m.documentRoutes)
	priv.Route("/files", m.fileRoutes)
	priv.Route("/credentials", m.credentialRoutes)
	priv.Route("/domains", m.domainRoutes)
	priv.Route("/certificates", m.certificateRoutes)
	priv.Route("/software", m.softwareRoutes)

	priv.Get("/expirations", httpx.H(m.expirations))
	priv.Route("/mailboxes", m.mailboxRoutes)
	priv.Route("/sla", m.slaRoutes)
	priv.Route("/time", m.timeRoutes)
	priv.Route("/projects", m.projectRoutes)
	priv.Route("/work-types", m.workTypeRoutes)
	priv.Route("/canned-replies", m.cannedRoutes)
}

// ---------------------------------------------------------------- custom fields

// contactClient returns a contact's client, for its custom field endpoints.
func (m *module) contactClient(ctx context.Context, id int64) (int64, error) {
	var clientID int64
	err := m.a.DB.QueryRow(ctx, `select client_id from contacts where id = $1`, id).Scan(&clientID)
	return clientID, notFound(err, "contact")
}

// ticketClient returns a ticket's client (0 for a ticket without one), for its custom field endpoints.
func (m *module) ticketClient(ctx context.Context, id int64) (int64, error) {
	var clientID *int64
	err := m.a.DB.QueryRow(ctx, `select client_id from tickets where id = $1`, id).Scan(&clientID)
	return deref(clientID), notFound(err, "ticket")
}

// ticketWritable refuses custom field changes on a closed ticket, like every other change. The share lock holds until
// the values are saved, so a close cannot land in between.
func (m *module) ticketWritable(ctx context.Context, db cfields.DB, id int64) error {
	var status string
	if err := db.QueryRow(ctx, `select status from tickets where id = $1 for share`, id).Scan(&status); err != nil {
		return notFound(err, "ticket")
	}
	if status == "closed" {
		return errTicketClosed
	}
	return nil
}

// saveContactFields stores the custom_fields of a contact's create or update request in its transaction.
func (m *module) saveContactFields(ctx context.Context, tx pgx.Tx, r *http.Request, id int64, created bool, in map[string]any) error {
	raw, sent := in["custom_fields"]
	if !sent && !created {
		return nil
	}
	p, err := cfields.Check(ctx, tx, cfields.Contact, raw, created)
	if err != nil {
		return err
	}
	changed, err := p.Save(ctx, m.a, tx, id, auth.From(ctx).ID)
	if err != nil {
		return err
	}
	if len(changed) > 0 && !created {
		var clientID int64
		if err := tx.QueryRow(ctx, `select client_id from contacts where id = $1`, id).Scan(&clientID); err != nil {
			return err
		}
		m.a.Audit(r, "update", "contact", id, clientID, cfields.ChangeSummary(changed))
	}
	return nil
}
