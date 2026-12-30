// Package hookeep receives, verifies and processes webhooks from any provider,
// inside your own app.
//
// Create a [Keeper] with [New], add a [Source] for each provider, register a
// handler for each event type, and mount the source as an [net/http.Handler].
//
// Delivery is at least once: a handler may run more than once for the same
// event, so handlers must be safe to repeat. There is no storage yet, so the
// handler runs during the request, duplicates reach it, and a failure makes the
// provider resend the event.
package hookeep
