// Package hookeep receives, verifies and processes webhooks from any provider,
// inside your own app.
//
// The providers package has ready-made configurations for common providers.
//
// Create a [Keeper] with [New], add a [Source] for each provider, register a
// handler for each event type, and mount the source as an [net/http.Handler].
//
// The handler runs during the request. Saving the event and processing it in the
// background are up to your app. If the handler returns an error, the provider
// is told to resend the event.
//
// Delivery is at least once: a handler may run more than once for the same
// event, so handlers must be safe to repeat.
package hookeep
