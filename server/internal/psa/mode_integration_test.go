//go:build integration

package psa

import (
	"context"
	"strings"
	"testing"

	"kajigger/internal/app"
)

// In single company mode the portal is an employee self-service portal: invoices, quotes, and payment methods
// are off whatever the saved portal setting says.
func TestPortalSettingsInSingleCompanyMode(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to a test database")
	}
	ctx := context.Background()
	m := newModule(testApp)
	t.Cleanup(func() { testApp.SetModeForTest(app.Mode{Mode: app.ModeMSP}) })

	testApp.SetModeForTest(app.Mode{Mode: app.ModeMSP})
	msp := loadPortalSettings(ctx, m)
	testApp.SetModeForTest(app.Mode{Mode: app.ModeSingle, CompanyClientID: 1})
	single := loadPortalSettings(ctx, m)
	if single.ShowInvoices || single.ShowQuotes || single.PaymentMethods {
		t.Fatalf("single company mode portal settings = %+v, want invoices, quotes, and payment methods off", single)
	}
	if single.Enabled != msp.Enabled || single.NewTickets != msp.NewTickets || single.ShowArticles != msp.ShowArticles {
		t.Fatalf("single company mode changed other portal settings: %+v, MSP %+v", single, msp)
	}
}
