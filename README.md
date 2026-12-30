# hookeep

Receive, verify and reliably process webhooks from any provider, inside your own Go app.

> **Status: early development, no release yet.** Receiving and verifying webhooks works. Storage, duplicate detection and background retries are not built yet, and the API may still change. [Feedback on the design](https://github.com/Muhadev/hookeep/issues) is welcome. See the [plan](PLAN.md).

**Delivery is at least once: your handler may run twice for the same event.** Providers resend events and apps crash halfway through work, so write handlers that are safe to repeat.

## What it replaces

Receiving webhooks properly means checking signatures, ignoring duplicates, retrying failures and not losing events when the app restarts. hookeep puts these in one library. There is no hosted service or dashboard, and your data stays in your app.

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

To support another provider, add another source with its own verifier, type and key.

| Provider sends | Use |
|---|---|
| A signature of the body | `hookeep.HMAC` |
| A signature of a timestamp and the body, as `t=...,v1=...` | `hookeep.TimestampedHMAC` |
| The secret itself | `hookeep.SharedSecret`, which is weaker: read its docs first |
| Something else | `hookeep.VerifierFunc` with your own function |

If events have no unique ID, build a key from several fields: `hookeep.Join(hookeep.FromJSON("event"), hookeep.FromJSON("data", "id"))`.

## Storage and background work are optional

By default hookeep needs no database and no worker. It verifies the webhook, then runs your handler during the request. If the handler fails, hookeep responds 500 and the provider resends. What happens next is up to you: write to your own database, add a job to your own queue, or call another service.

For apps that don't already have a queue, an optional add-on is planned. You would give hookeep access to **your own Postgres database**, and it would save events there, ignore duplicates and retry failures. The workers would run inside your app. hookeep never hosts, creates or connects to a database that you didn't give it.

| | Default | With storage (planned) |
|---|---|---|
| You provide | Nothing | Your Postgres database |
| Handler runs | During the request | In the background, inside your app |
| Handler fails | The provider resends | hookeep retries |
| Duplicates | Reach your handler | Ignored |

An in-memory store is also planned, for development and tests only, because a restart loses its events.

## Responses

| Situation | Response |
|---|---|
| Event handled, or saved for later | 200 |
| Duplicate of a saved event | 200 |
| No handler for the event type | 200, and the event is ignored |
| Handler returns a `hookeep.Permanent` error (no storage) | 200, so the provider stops resending |
| Type or key can't be read | 400 |
| Signature is wrong or missing | 401 |
| Method isn't POST | 405 |
| Body is too large | 413 |
| Handler fails (no storage), or saving fails | 500, so the provider resends |
| Too many requests at once | 503, so the provider resends |

## Security

- Signatures are checked against the raw body before anything is parsed, routed or saved.
- A missing verifier or empty secret stops your app at startup.
- hookeep never logs secrets, signatures, payloads or the text of handler errors. Log what you need inside your handler.
- Without storage, a captured request can be sent to you again: within 5 minutes if the signature has a timestamp, at any time if it doesn't. Make handlers safe to repeat.
- A source accepts several secrets at once, so you can replace one without downtime.
- The core uses only the standard library.

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Requirements

Supports the two latest Go releases, currently 1.26 and 1.27.

## Licence

[MIT](LICENSE)
