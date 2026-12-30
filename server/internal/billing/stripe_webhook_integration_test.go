//go:build integration

package billing

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kajigger/internal/httpx"
)

// Stripe's events can be larger than what callers without a sign-in may send elsewhere; nothing larger than an event
// can be is read.
func TestStripeWebhookSizes(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}
	before, err := a.GetSecret(ctx, "stripe.webhook_secret")
	if err != nil {
		t.Fatal(err)
	}
	const secret = "whsec_test_of_sizes"
	if err := a.SetSecret(ctx, "stripe.webhook_secret", secret); err != nil {
		t.Fatal(err)
	}
	id := "evt_sizes_" + time.Now().Format("150405.000000")
	t.Cleanup(func() {
		_ = a.SetSecret(ctx, "stripe.webhook_secret", before)
		_, _ = a.DB.Exec(ctx, `delete from stripe_events where id = $1`, id)
	})
	post := func(padding int) int {
		body := fmt.Sprintf(`{"id":%q,"object":"event","type":"product.updated","data":{"object":{"padding":%q}}}`, id, strings.Repeat("x", padding))
		at := time.Now().Unix()
		mac := hmac.New(sha256.New, []byte(secret))
		fmt.Fprintf(mac, "%d.%s", at, body)
		r := httptest.NewRequest("POST", "/api/v1/stripe/webhook", strings.NewReader(body))
		r.Header.Set("Stripe-Signature", fmt.Sprintf("t=%d,v1=%s", at, hex.EncodeToString(mac.Sum(nil))))
		w := httptest.NewRecorder()
		httpx.GuardBodies(http.HandlerFunc(m.stripeWebhook)).ServeHTTP(w, r)
		return w.Code
	}
	if code := post(200 << 10); code != 200 {
		t.Errorf("an event of 200 KiB: %d", code)
	}
	if code := post(stripeEventMax); code != 413 {
		t.Errorf("an event over the limit: %d, want 413", code)
	}
}
