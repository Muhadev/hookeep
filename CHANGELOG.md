# Changelog

Notable changes to hookeep. Versions follow [Semantic Versioning](https://semver.org). Before v1.0, a new minor version may change the API, and this file will say how to update.

## Unreleased

## v0.1.0-alpha.1 - 2026-12-30

The first version to try. Not for production yet: the examples haven't been tried against real webhooks, and nobody but the author has reviewed the security. The API may change.

### Added

- Receive webhooks through `net/http`, with limits on body size and concurrent requests.
- Verify HMAC, timestamped HMAC and shared-secret signatures, or use your own function.
- Accept several secrets at once, so that one can be replaced without downtime.
- Read an event's type and key from JSON, headers or your own function.
- Examples for Stripe, Paystack and Flutterwave.
- `hookeeptest`, which checks your configuration against sample webhooks.
