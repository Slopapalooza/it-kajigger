package netbox

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	"kajigger/internal/httpx"
)

// neededVersion is the oldest NetBox IT-Kajigger is meant for.
const neededVersion = "4.5"

// componentTenantVersion is the first NetBox that limits device components (interfaces, ports, bays, inventory items)
// to a tenant. An older one ignores that filter, as NetBox does with filters it does not know, and answers with the
// components of every tenant.
var componentTenantVersion = []int{4, 4, 8}

var versionPattern = regexp.MustCompile(`^v?(\d+)\.(\d+)(?:\.(\d+))?`)

// limitsComponents reports whether a NetBox version ("4.5.10", "4.6.0-beta1") limits device components to a tenant.
// One that cannot be read counts as too old.
func limitsComponents(version string) bool {
	m := versionPattern.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	v := make([]int, 3)
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return slices.Compare(v, componentTenantVersion) >= 0
}

// knownVersion is Status with a cache. A version that is too old is asked for again after 30 seconds, so that an
// update of NetBox shows soon.
func (c *Client) knownVersion(ctx context.Context) (string, error) {
	const key = "status\x00version"
	if v, ok := c.cache.get(key); ok {
		return v.(string), nil
	}
	version, err := c.Status(ctx)
	if err != nil {
		return "", err
	}
	ttl := metaTTL
	if !limitsComponents(version) {
		ttl = catalogTTL
	}
	c.cache.set(key, version, ttl)
	return version, nil
}

// needComponentTenants refuses to work with device components in client scope when NetBox cannot limit them to a tenant.
func (c *Client) needComponentTenants(ctx context.Context) error {
	version, err := c.knownVersion(ctx)
	if err != nil {
		return err
	}
	if !limitsComponents(version) {
		return errTooOld(version)
	}
	return nil
}

// tenantMissing is the error for a record that came without the tenant field its type has in the needed version.
func (c *Client) tenantMissing(ctx context.Context) error {
	version, err := c.knownVersion(ctx)
	if err != nil {
		version = "unknown"
	}
	return errTooOld(version)
}

func errTooOld(version string) error {
	return &httpx.Error{Status: http.StatusBadGateway, Code: "netbox_too_old", Message: "This NetBox (version " + version +
		") cannot limit these records to one client, so they are not shown or changed here. An administrator has to update NetBox to version " +
		neededVersion + " or later."}
}

// versionWarning says what does not work with a NetBox version, or "" when everything does.
func versionWarning(version string) string {
	if limitsComponents(version) {
		return ""
	}
	return "This NetBox (version " + version + ") is too old. On a client's pages, interfaces, ports, bays, inventory items, and other records " +
		"it cannot limit to one client are not shown or changed. Everything else works. Update NetBox to version " + neededVersion + " or later."
}

// savedWarning checks the version of a NetBox whose settings were just saved. Saving never fails because of it.
func (c *Client) savedWarning(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	version, err := c.Status(ctx)
	if err == nil {
		return versionWarning(version)
	}
	reason := "it did not answer in time"
	var he *httpx.Error
	if errors.As(httpErr(err), &he) {
		reason = he.Message
	}
	return "The settings are saved, but the version of NetBox could not be checked: " + reason
}
