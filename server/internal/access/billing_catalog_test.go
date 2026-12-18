package access

import (
	"testing"

	"kajigger/internal/auth"
)

// The billing catalog is shared by every client: technicians limited to selected clients read it but cannot change it.
func TestBillingCatalogIsAllClients(t *testing.T) {
	billing := user([]string{"billing.view", "billing.edit"}, true)
	limited := user([]string{"billing.view", "billing.edit"}, false, 4)
	viewer := user([]string{"billing.view"}, true)
	cases := []struct {
		name         string
		u            *auth.User
		method, path string
		allowed      bool
	}{
		{"billing changes a tax rate", billing, "PATCH", "/billing/tax-rates/3", true},
		{"limited reads tax rates", limited, "GET", "/billing/tax-rates", true},
		{"limited cannot change a tax rate", limited, "PATCH", "/billing/tax-rates/3", false},
		{"limited cannot delete a tax rate", limited, "DELETE", "/billing/tax-rates/3", false},
		{"limited cannot add a product", limited, "POST", "/billing/products", false},
		{"limited cannot change a product", limited, "PATCH", "/billing/products/9", false},
		{"limited cannot restore a product", limited, "POST", "/billing/products/9/restore", false},
		{"limited cannot add a vendor payment method", limited, "POST", "/billing/purchase-payment-methods", false},
		{"billing adds a product", billing, "POST", "/billing/products", true},
		{"viewer cannot add a product", viewer, "POST", "/billing/products", false},
		{"limited still bills its clients", limited, "POST", "/billing/invoices", true},
		{"limited still records purchases", limited, "POST", "/billing/purchases", true},
	}
	for _, c := range cases {
		err := checkRoute(c.u, c.method, split(c.path))
		if (err == nil) != c.allowed {
			t.Errorf("%s: %s %s allowed=%v, err=%v", c.name, c.method, c.path, c.allowed, err)
		}
	}
}
