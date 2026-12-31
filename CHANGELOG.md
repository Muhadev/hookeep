# Changelog

Notable changes to hookeep. Versions follow [Semantic Versioning](https://semver.org). Before v1.0, a new minor version may change the API, and this file will say how to update.

## Unreleased

## v0.1.0-alpha.1 - 2026-12-31

The first version to try. Not for production yet: the providers haven't been tried against real webhooks, and nobody but the author has reviewed the security. The API may change.

### Added

- Receive webhooks through `net/http`, with limits on body size and concurrent requests for each source.
- `Config.ReadTimeout` disconnects clients that send a body too slowly, after 10 seconds by default.
- `SourceConfig.MaxBodyBytes`, for providers that send large webhooks. It is set for GitHub and Meta.
- `SourceConfig.KeepHeaders` and `Event.Header`, for providers that put something useful in a header, such as Shopify's shop.
- `Validator`, so that your own verifiers can stop the app at startup too.
- Verify HMAC, timestamped HMAC and shared-secret signatures, or use your own function.
- Accept several secrets at once, so that one can be replaced without downtime.
- Read an event's type and key from JSON, headers or your own function.
- `providers` package with ready-made configurations for Stripe, Paystack, Flutterwave, GitHub, OPay, M-Pesa Express, Shopify, Slack, Zoom, Meta, Discord, Svix and Standard Webhooks. They follow the providers' docs, but haven't been tried against real webhooks.
- `SourceConfig.Setup` answers the requests some providers send to check your URL.
- `URLSecret`, for providers that sign nothing. It is the weakest check, so read its docs first.
- `StandardWebhooks` and `Ed25519` verifiers.
- `HMAC.Timestamp`, for signatures that cover a timestamp from another header.
- `BodyHash`, a key for events that have no ID.
- Examples for Stripe, Paystack and Flutterwave.
- `hookeeptest`, which checks your configuration against sample webhooks.
- `hookeeptest.NewRequest` makes signed webhooks for testing your handlers.
- `Config.Observe` reports the outcome of each request, for metrics.
