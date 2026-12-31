# hookeep

Receive and verify webhooks from any provider, inside your own Go app.

> **Status: alpha.** Ready to try, but not for production yet. The API may still change. [Feedback on the design](https://github.com/Muhadev/hookeep/issues) is welcome. See the [plan](PLAN.md).

**Delivery is at least once: your handler may run twice for the same event.** Providers resend events and apps crash halfway through work, so write handlers that are safe to repeat.

## What it replaces

Every provider signs its webhooks differently, so apps end up with separate code for each one. hookeep gives you one way to check signatures, limit requests, read the event's type and key, and call the right handler. There is no hosted service or dashboard, and your data stays in your app.

It doesn't send webhooks or route them between services.

## Example

```go
package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/muhadev/hookeep"
	"github.com/muhadev/hookeep/providers"
)

func main() {
	keeper, err := hookeep.New(hookeep.Config{})
	if err != nil {
		log.Fatal(err)
	}

	stripe, err := keeper.Source(providers.Stripe(os.Getenv("STRIPE_WEBHOOK_SECRET")))
	if err != nil {
		log.Fatal(err)
	}
	stripe.Handle("invoice.paid", invoicePaid)

	mux := http.NewServeMux()
	mux.Handle("/webhooks/stripe", stripe)

	server := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}

// invoicePaid may run more than once for the same event.
func invoicePaid(ctx context.Context, event hookeep.Event) error {
	var body struct {
		Data struct {
			Object struct {
				ID string `json:"id"`
			} `json:"object"`
		} `json:"data"`
	}
	if err := json.Unmarshal(event.Payload, &body); err != nil {
		return hookeep.Permanent(err) // Trying again can't fix bad JSON.
	}
	return markInvoicePaid(ctx, body.Data.Object.ID)
}

// markInvoicePaid stands in for your own code. Setting a status is safe to
// repeat. Adding to a balance is not.
func markInvoicePaid(ctx context.Context, invoiceID string) error {
	log.Printf("invoice %s is paid", invoiceID)
	return nil
}
```

Install it with `go get github.com/muhadev/hookeep`.

## Guides

- [Getting started](docs/getting-started.md): receive your first webhook on your own computer
- [Adding a provider](docs/adding-a-provider.md): signatures, event types and choosing a key
- [Going to production](docs/production.md): a checklist, metrics, replacing secrets, stopping safely and what to watch

## Providers

| Provider | Use | Notes |
|---|---|---|
| Stripe | `providers.Stripe` | |
| Paystack | `providers.Paystack` | `PaystackDeprecated` for the older signature, which is never used as a fallback. [Example](examples/paystack/main.go) |
| Flutterwave | `providers.Flutterwave` | `FlutterwaveV3` for the v3 API. [Example](examples/flutterwave/main.go) |
| OPay | `providers.OPay` | Payment callbacks signed in the body. Read its docs: only some fields are signed |
| M-Pesa Express (STK push) | `providers.MpesaExpress` | **Callbacks aren't signed.** Read its docs first |
| GitHub | `providers.GitHub` | Set the content type to `application/json`. Failed webhooks aren't resent unless you ask GitHub to |
| Shopify | `providers.Shopify` | The shop is in `event.Header` |
| Slack | `providers.Slack` | Events API. Answers the URL check |
| Zoom | `providers.Zoom` | Answers the URL check |
| WhatsApp, Messenger, Instagram | `providers.Meta` | Answers the URL check |
| Discord | `providers.Discord` | Webhook events. Answers the URL check |
| Clerk, Resend and others that use Svix | `providers.Svix` | |
| Any that follow [Standard Webhooks](https://www.standardwebhooks.com) | `providers.StandardWebhooks` | |

These follow each provider's docs but **have not been tried against real webhooks yet**. If you try one, please [tell us](https://github.com/Muhadev/hookeep/issues) how it went.

For any other provider, describe how it signs webhooks and where the type and key are. See [Adding a provider](docs/adding-a-provider.md).

If events have no unique ID, build a key from several fields: `hookeep.Join(hookeep.FromJSON("event"), hookeep.FromJSON("data", "id"))`.

## Saving and processing events

hookeep verifies each webhook and passes it to your handler. Your app's database and workers do the rest. For most events:

1. In the handler, save the event to your database and return.
2. In your worker, process the saved event.

```go
func saveEvent(ctx context.Context, event hookeep.Event) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO webhook_events (source, event_key, type, payload)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (source, event_key) DO NOTHING`,
		event.Source, event.Key, event.Type, event.Payload)
	return err
}
```

This example is for Postgres and needs a unique constraint on `(source, event_key)`, so a resent event is saved only once. If saving fails, return the error: hookeep responds 500, and most providers resend. GitHub doesn't, so [resend its failed webhooks yourself](https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries).

## Testing

**Your handlers.** `hookeeptest.NewRequest` makes a signed webhook, so you can test your app without a provider. Use a made-up secret:

```go
func TestInvoicePaid(t *testing.T) {
	config := providers.Stripe("whsec_test")
	app, paid := newApp(t, config) // Your app, set up with this source.

	r := hookeeptest.NewRequest(t, config, "/webhooks/stripe",
		`{"id":"evt_1","type":"invoice.paid","data":{"object":{"id":"in_1"}}}`)
	w := httptest.NewRecorder()
	app.ServeHTTP(w, r)

	if w.Code != http.StatusOK || !paid["evt_1"] {
		t.Errorf("status = %d, paid = %v", w.Code, paid)
	}
}
```

**Your configuration.** A wrong key makes your app drop real events. Before going live, record a few webhooks from the provider's test mode and check your source against them:

```go
func TestStripe(t *testing.T) {
	hookeeptest.Check(t, stripeConfig, hookeeptest.Sample{
		Name:   "invoice paid",
		Header: http.Header{"Stripe-Signature": {"t=1700000000,v1=..."}},
		Body:   body, // The exact bytes that Stripe sent.
		SentAt: time.Unix(1700000000, 0),
	})
}
```

`Check` fails if a webhook is rejected, if two different events share a key, or if a resent event gets a new key.

## Responses

| Situation | Response |
|---|---|
| Handler succeeds | 200 |
| No handler for the event type | 200, and the event is ignored. The first of each type is logged as a warning |
| Handler returns a `hookeep.Permanent` error | 200, so the provider stops resending |
| Type or key can't be read | 400 |
| Signature is wrong or missing | 401 |
| Setup request, for providers that send them | The reply the provider expects |
| Method isn't POST, or GET for a provider that uses it for setup | 405 |
| Body is too large | 413. The limit is 1 MiB, or 25 MiB for GitHub and 3 MiB for Meta |
| Handler returns any other error, or panics | 500, which asks the provider to resend |
| Too many requests at once | 503, which asks the provider to resend |

## Security

- Signatures are checked against the raw body before anything is parsed, routed or saved.
- A missing verifier, an empty secret or a secret with a stray space or newline stops your app at startup.
- hookeep never logs secrets, signatures, payloads or the text of handler errors. Log what you need inside your handler.
- Some providers don't sign everything: Flutterwave v3 and M-Pesa sign nothing, and OPay signs only some fields. Confirm those payments through the provider's API.
- An attacker who captures a request can send it to you again: within 5 minutes if the signature has a timestamp, at any time if it doesn't. The unique constraint above stops it from being saved twice, except for GitHub and Shopify: they don't sign the event ID, so an attacker can change it. Make those handlers safe to repeat.
- Slow clients are disconnected after 10 seconds, and one provider can't block another. An attacker with many connections can still get webhooks over 32 KiB rejected, so limit connections in your proxy if you expect abuse.
- The body size limit protects your server's memory. Change it with `MaxBodyBytes`.
- A source accepts several secrets at once, so you can replace one without downtime. The ready-made Zoom, Meta and Discord setups take only one.
- hookeep uses only the standard library.

See [docs/security.md](docs/security.md) for the threats covered, the tests behind each claim and what your app must do. [docs/benchmarks.md](docs/benchmarks.md) has performance numbers.

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Requirements

Supports the two latest Go releases, currently 1.26 and 1.27. Tested on Linux, macOS and Windows.

Before v1.0, a new minor version may change the API. The [changelog](CHANGELOG.md) says how to update. To help, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[MIT](LICENSE)
