// Package hookeep receives and verifies webhooks from any provider, inside your
// own app, and passes each one to your handler.
//
// Create a [Keeper] with [New], add a [Source] for each provider, register a
// handler for each event type, and mount the source as an [net/http.Handler]. The
// providers package has ready-made configurations.
//
// A handler may run more than once for the same event, so its work must be safe to
// repeat.
package hookeep
