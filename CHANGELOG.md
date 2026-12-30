# Changelog

Notable changes to hookeep. Versions follow [Semantic Versioning](https://semver.org). Before v1.0, a new minor version may change the API, and this file will say how to update.

## Unreleased

### Added

- Receive webhooks through `net/http`, with limits on body size and concurrent requests.
- Verify HMAC, timestamped HMAC and shared-secret signatures, or use your own function.
- Accept several secrets at once, so that one can be replaced without downtime.
- Read an event's type and key from JSON, headers or your own function.
- Examples for Stripe, Paystack and Flutterwave.
- `hookeeptest`, which checks your configuration against sample webhooks.
