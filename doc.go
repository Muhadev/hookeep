// Package hookeep receives, verifies and processes webhooks from any provider,
// inside your own app.
//
// Delivery is at least once: a handler may run more than once for the same
// event, so handlers must be safe to repeat.
//
// This package is an API draft. [Keeper.Source] returns [ErrNotImplemented],
// and every verifier rejects every request, so it cannot accept a webhook yet.
package hookeep
