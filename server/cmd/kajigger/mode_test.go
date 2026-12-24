package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/accounting"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/billing"
	"kajigger/internal/branding"
	"kajigger/internal/config"
	"kajigger/internal/core"
	"kajigger/internal/fields"
	"kajigger/internal/netbox"
	"kajigger/internal/psa"
	"kajigger/internal/reports"
	"kajigger/internal/rmm"
	"kajigger/internal/update"
)

// modeRouter mounts every module as main does, with a signed-in administrator and no database: a guarded route
// answers before its handler runs, and an unguarded one reaches its handler (which fails without a database; the
// recoverer turns that into a 500, never "msp_only").
func modeRouter(mode string) http.Handler {
	a := &app.App{Cfg: &config.Config{PublicURL: "http://localhost"}, Auth: &auth.Service{}}
	a.SetModeForTest(app.Mode{Mode: mode, CompanyClientID: 1})
	admin := &auth.User{ID: 1, Name: "Admin", Role: "admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler { // a quiet recoverer: handlers without a database panic
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if recover() != nil {
					w.WriteHeader(http.StatusInternalServerError)
				}
			}()
			next.ServeHTTP(w, r)
		})
	})
	r.Route("/api/v1", func(api chi.Router) {
		api.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), admin)))
			})
		})
		priv := api.With()
		core.Mount(api, priv, a)
		psa.Mount(api, priv, a)
		billing.Mount(api, priv, a)
		netbox.Mount(api, priv, a)
		rmm.Mount(api, priv, a)
		fields.Mount(priv, a)
		reports.Mount(priv, a)
		accounting.Mount(api, priv, a)
		update.Mount(api, priv, a)
		branding.Mount(api, priv, a)
	})
	return r
}

func errorCode(t *testing.T, h http.Handler, method, path string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	var body *strings.Reader
	if method == http.MethodGet {
		body = strings.NewReader("")
	} else {
		body = strings.NewReader("{}")
	}
	req := httptest.NewRequest(method, "/api/v1"+path, body)
	req.Header.Set("X-Requested-With", "kajigger")
	h.ServeHTTP(rec, req)
	var out struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out.Code
}

// Features that exist only in MSP mode: in single company mode they answer 404 "msp_only".
var mspOnlyRoutes = [][2]string{
	{"GET", "/billing/invoices"}, {"POST", "/billing/invoices"}, {"GET", "/billing/invoices/1"}, {"POST", "/billing/invoices/1/send"},
	{"POST", "/billing/invoices/1/payments"}, {"GET", "/billing/payments"}, {"POST", "/billing/payments/1/refund"},
	{"GET", "/billing/unbilled"}, {"POST", "/billing/unbilled/invoice"},
	{"GET", "/billing/materials"}, {"POST", "/billing/materials"},
	{"GET", "/billing/quotes"}, {"POST", "/billing/quotes"}, {"GET", "/billing/agreements"}, {"POST", "/billing/agreements"},
	{"GET", "/billing/recurring"}, {"POST", "/billing/recurring/1/run"},
	{"GET", "/billing/clients/1"}, {"PATCH", "/billing/clients/1/auto-billing"}, {"DELETE", "/billing/clients/1/autopay"},
	{"GET", "/billing/tax-rates/"}, {"POST", "/billing/products/"}, {"PATCH", "/billing/products/1"}, {"DELETE", "/billing/products/1"},
	{"POST", "/billing/stripe/test"}, {"POST", "/billing/auto-billing/run"},
	{"GET", "/public/invoices/abc"}, {"POST", "/public/invoices/abc/pay"}, {"GET", "/public/quotes/abc"}, {"POST", "/public/quotes/abc/accept"},
	{"GET", "/accounting/"}, {"POST", "/accounting/sync"}, {"POST", "/public/accounting/qbwc"},
	{"GET", "/reports/revenue"}, {"GET", "/reports/aging"}, {"GET", "/reports/recurring"}, {"GET", "/reports/summary"},
}

// Kept in both modes: purchasing, the shared billing settings, outgoing email, and the rest of the product.
var keptRoutes = [][2]string{
	{"GET", "/billing/settings"}, {"GET", "/billing/summary"}, {"GET", "/billing/purchases"}, {"POST", "/billing/purchases"}, {"GET", "/billing/products/"},
	{"GET", "/billing/purchase-payment-methods/"}, {"GET", "/settings-mail"}, {"POST", "/stripe/webhook"},
	{"GET", "/tickets"}, {"GET", "/time"}, {"GET", "/projects/"}, {"GET", "/clients/"}, {"PATCH", "/clients/1"},
	{"GET", "/reports/tickets"}, {"GET", "/reports/devices"},
}

func TestSingleCompanyModeTurnsOffMSPFeatures(t *testing.T) {
	single := modeRouter(app.ModeSingle)
	for _, rt := range mspOnlyRoutes {
		if status, code := errorCode(t, single, rt[0], rt[1]); status != http.StatusNotFound || code != "msp_only" {
			t.Errorf("single company mode: %s %s = %d %q, want 404 msp_only", rt[0], rt[1], status, code)
		}
	}
	for _, rt := range keptRoutes {
		if _, code := errorCode(t, single, rt[0], rt[1]); code == "msp_only" || code == "single_company" {
			t.Errorf("single company mode: %s %s is turned off, want it kept", rt[0], rt[1])
		}
	}
}

func TestMSPModeKeepsEverything(t *testing.T) {
	msp := modeRouter(app.ModeMSP)
	for _, rt := range append(append([][2]string{}, mspOnlyRoutes...), [2]string{"POST", "/clients/"}, [2]string{"DELETE", "/clients/1"}) {
		if _, code := errorCode(t, msp, rt[0], rt[1]); code == "msp_only" || code == "single_company" {
			t.Errorf("MSP mode: %s %s = %q, want it available", rt[0], rt[1], code)
		}
	}
}

func TestSingleCompanyModeKeepsOneClient(t *testing.T) {
	single := modeRouter(app.ModeSingle)
	for _, rt := range [][2]string{{"POST", "/clients"}, {"POST", "/clients/"}, {"DELETE", "/clients/1"}, {"POST", "/clients/7/restore"}} {
		if status, code := errorCode(t, single, rt[0], rt[1]); status != http.StatusConflict || code != "single_company" {
			t.Errorf("single company mode: %s %s = %d %q, want 409 single_company", rt[0], rt[1], status, code)
		}
	}
	// Editing the company and its sub-resources stays possible.
	for _, rt := range [][2]string{{"PATCH", "/clients/1"}, {"POST", "/clients/1/netbox/link"}, {"GET", "/clients/1"}} {
		if _, code := errorCode(t, single, rt[0], rt[1]); code == "single_company" {
			t.Errorf("single company mode: %s %s refused, want it allowed", rt[0], rt[1])
		}
	}
}

func TestSingleCompanyModeReportCatalog(t *testing.T) {
	catalog := func(mode string) (keys []string, clientGroups int) {
		rec := httptest.NewRecorder()
		modeRouter(mode).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/reports", nil))
		var out struct {
			Items []struct {
				Key    string `json:"key"`
				Groups []struct {
					Value string `json:"value"`
				} `json:"groups"`
			} `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s mode: %v (%s)", mode, err, rec.Body.String())
		}
		for _, it := range out.Items {
			keys = append(keys, it.Key)
			for _, g := range it.Groups {
				if g.Value == "client" {
					clientGroups++
				}
			}
		}
		return keys, clientGroups
	}
	keys, groups := catalog(app.ModeSingle)
	if got := strings.Join(keys, ","); got != "time,tickets,devices,compliance" || groups != 0 {
		t.Errorf("single company mode reports = %s with %d client groupings, want time,tickets,devices,compliance without any", got, groups)
	}
	keys, groups = catalog(app.ModeMSP)
	if len(keys) != 8 || groups == 0 {
		t.Errorf("MSP mode reports = %v with %d client groupings, want all 8 with client groupings", keys, groups)
	}
}
