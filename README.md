# hookeep

Receive and verify webhooks from any provider, inside your own Go app.

> **Status: early development, no release yet.** Receiving and verifying webhooks works. The API may still change. [Feedback on the design](https://github.com/Muhadev/hookeep/issues) is welcome. See the [plan](PLAN.md).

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
)

func main() {
	keeper, err := hookeep.New(hookeep.Config{})
	if err != nil {
		log.Fatal(err)
	}

	stripe, err := keeper.Source(hookeep.SourceConfig{
		Name: "stripe",
		Verifier: hookeep.TimestampedHMAC{
			Header:    "Stripe-Signature",
			Algorithm: hookeep.SHA256,
			Secrets:   hookeep.NewSecrets(os.Getenv("STRIPE_WEBHOOK_SECRET")),
		},
		Type: hookeep.FromJSON("type"),
		Key:  hookeep.FromJSON("id"),
	})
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
- [Going to production](docs/production.md): a checklist, replacing secrets, stopping safely and what to watch

## Providers

To support another provider, add another source with its own verifier, type and key.

| Provider sends | Use |
|---|---|
| A signature of the body | `hookeep.HMAC` |
| A signature of a timestamp and the body, as `t=...,v1=...` | `hookeep.TimestampedHMAC` |
| The secret itself | `hookeep.SharedSecret`, which is weaker: read its docs first |
| Something else | `hookeep.VerifierFunc` with your own function |

Ready-made examples:

| Provider | Example | Notes |
|---|---|---|
| Stripe | [examples/quickstart](examples/quickstart/main.go) | |
| Paystack | [examples/paystack](examples/paystack/main.go) | Current and deprecated signatures |
| Flutterwave | [examples/flutterwave](examples/flutterwave/main.go) | v4 and v3 APIs |

These follow each provider's docs but have not been tried against real webhooks yet.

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

This example is for Postgres and needs a unique constraint on `(source, event_key)`, so a resent event is saved only once. If saving fails, return the error: hookeep responds 500 and the provider resends.

## Testing your setup

A wrong key makes your app drop real events. Before going live, record a few webhooks from the provider's test mode and check your source against them:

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
| No handler for the event type | 200, and the event is ignored |
| Handler returns a `hookeep.Permanent` error | 200, so the provider stops resending |
| Type or key can't be read | 400 |
| Signature is wrong or missing | 401 |
| Method isn't POST | 405 |
| Body is too large | 413 |
| Handler returns any other error, or panics | 500, so the provider resends |
| Too many requests at once | 503, so the provider resends |

## Security

- Signatures are checked against the raw body before anything is parsed, routed or saved.
- A missing verifier or empty secret stops your app at startup.
- hookeep never logs secrets, signatures, payloads or the text of handler errors. Log what you need inside your handler.
- An attacker who captures a request can send it to you again: within 5 minutes if the signature has a timestamp, at any time if it doesn't. The unique constraint above stops it from being saved twice.
- Slow or stalled clients can't block real webhooks. Set `ReadTimeout` on your server, as in the example, to disconnect them.
- A source accepts several secrets at once, so you can replace one without downtime.
- The core uses only the standard library.

See [docs/security.md](docs/security.md) for the threats covered, the tests behind each claim and what your app must do. [docs/benchmarks.md](docs/benchmarks.md) has performance numbers.

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Requirements

Supports the two latest Go releases, currently 1.26 and 1.27.

Before v1.0, a new minor version may change the API. The [changelog](CHANGELOG.md) says how to update. To help, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[MIT](LICENSE)
