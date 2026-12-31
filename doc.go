// Package hookeep receives and verifies webhooks from any provider, inside your
// own app, and passes each one to your handler.
//
// The providers package has ready-made configurations for common providers.
//
// Create a [Keeper] with [New], add a [Source] for each provider, register a
// handler for each event type, and mount the source as an [net/http.Handler].
//
// The handler runs during the request. Saving the event and processing it in the
// background are up to your app. If the handler returns an error, the response is
// a 500, which asks the provider to resend the event. Most do, but GitHub doesn't.
//
// Delivery is at least once: a handler may run more than once for the same
// event, so handlers must be safe to repeat.
package hookeep
