package hookeeptest_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/muhadev/hookeep"
	"github.com/muhadev/hookeep/hookeeptest"
	"github.com/muhadev/hookeep/providers"
)

const whsec = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"

// Send a signed webhook to your own app.
func TestInvoicePaid(t *testing.T) {
	config := providers.Stripe("whsec_test")
	app, paid := newApp(t, config)

	r := hookeeptest.NewRequest(t, config, "/webhooks/stripe",
		`{"id":"evt_1","type":"invoice.paid","data":{"object":{"id":"in_1"}}}`)
	w := httptest.NewRecorder()
	app.ServeHTTP(w, r)

	if w.Code != http.StatusOK || !paid["evt_1"] {
		t.Errorf("status = %d, paid = %v", w.Code, paid)
	}
}

// newApp stands in for a developer's app.
func newApp(t *testing.T, config hookeep.SourceConfig) (http.Handler, map[string]bool) {
	keeper, err := hookeep.New(hookeep.Config{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	source, err := keeper.Source(config)
	if err != nil {
		t.Fatal(err)
	}
	paid := map[string]bool{}
	source.Handle("invoice.paid", func(_ context.Context, e hookeep.Event) error {
		paid[e.Key] = true
		return nil
	})
	mux := http.NewServeMux()
	mux.Handle("/webhooks/stripe", source)
	return mux, paid
}

func TestNewRequest(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	tests := map[string]struct {
		config  hookeep.SourceConfig
		body    string
		headers []string
	}{
		"Stripe":             {config: providers.Stripe("a", "old"), body: `{"id":"1","type":"x"}`},
		"Paystack":           {config: providers.Paystack("a"), body: `{"event":"x","data":{}}`},
		"PaystackDeprecated": {config: providers.PaystackDeprecated("a"), body: `{"event":"x","data":{}}`},
		"Flutterwave":        {config: providers.Flutterwave("a"), body: `{"webhook_id":"1","type":"x"}`},
		"FlutterwaveV3":      {config: providers.FlutterwaveV3("a"), body: `{"event":"x","data":{}}`},
		"OPay": {config: providers.OPay("a"), body: `{"type":"x","payload":{"amount":"1","currency":"NGN","reference":"r",
			"refunded":false,"status":"SUCCESS","timestamp":"2022-05-07T06:20:46Z","transactionId":"1","note":"<&>"}}`},
		"MpesaExpress":     {config: providers.MpesaExpress(secret), body: `{"Body":{"stkCallback":{"CheckoutRequestID":"1","ResultCode":0}}}`},
		"GitHub":           {config: providers.GitHub("a"), body: `{}`, headers: []string{"X-GitHub-Event", "X-GitHub-Delivery"}},
		"Shopify":          {config: providers.Shopify("a"), body: `{}`, headers: []string{"X-Shopify-Topic", "X-Shopify-Webhook-Id"}},
		"Slack":            {config: providers.Slack("a"), body: `{"type":"event_callback","event_id":"1","event":{"type":"x"}}`},
		"Zoom":             {config: providers.Zoom("a"), body: `{"event":"x"}`},
		"Meta":             {config: providers.Meta("a", "b"), body: `{"object":"x"}`},
		"Discord":          {config: providers.Discord(hookeeptest.Ed25519Key(t)), body: `{"type":1,"event":{"type":"x"}}`},
		"StandardWebhooks": {config: providers.StandardWebhooks("acme", whsec), body: `{"type":"x"}`},
		"Svix":             {config: providers.Svix("clerk", whsec), body: `{"type":"x"}`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			send := func(change func(*http.Request)) hookeep.Result {
				var result hookeep.Result
				keeper, err := hookeep.New(hookeep.Config{
					Logger:  slog.New(slog.DiscardHandler),
					Observe: func(_ context.Context, r hookeep.Result) { result = r },
				})
				if err != nil {
					t.Fatal(err)
				}
				source, err := keeper.Source(tt.config)
				if err != nil {
					t.Fatal(err)
				}
				handler := func(context.Context, hookeep.Event) error { return nil }
				source.Handle("x", handler)
				source.Handle(providers.MpesaExpressResult, handler)

				r := hookeeptest.NewRequest(t, tt.config, "/webhooks/", tt.body)
				for _, h := range tt.headers {
					r.Header.Set(h, "x")
				}
				change(r)
				source.ServeHTTP(httptest.NewRecorder(), r)
				return result
			}
			if got := send(func(*http.Request) {}); got.Outcome != hookeep.Handled {
				t.Errorf("outcome = %q, want handled", got.Outcome)
			}
			unsigned := func(r *http.Request) {
				r.Header, r.URL.Path = http.Header{}, "/webhooks/"
				r.Body = io.NopCloser(strings.NewReader(tt.body))
			}
			if got := send(unsigned); got.Outcome != hookeep.Unverified {
				t.Errorf("without a signature: outcome = %q, want unverified", got.Outcome)
			}
		})
	}
}
