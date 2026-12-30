# Security

A webhook endpoint is public, and anyone can send it a request. This page lists what hookeep protects against, the evidence for each claim, and what is left to your app.

## What hookeep does

| Threat | Protection | Evidence |
|---|---|---|
| Forged event | The signature is checked against the raw body before anything uses it | `TestHMAC`, `TestTimestampedHMAC`, `TestHMACRejectsEveryChangedByte`, `FuzzTimestampedHMAC`; `TestResponses` checks the order of steps |
| Guessing a secret from response times | Signatures and secrets are compared with `hmac.Equal` | By code review: `matchHMAC` and `SharedSecret.Verify` in [verify.go](../verify.go) |
| Choosing a weaker signature | Only the configured algorithm and `v1` entries are accepted | `TestHMAC`, `TestTimestampedHMAC` |
| Missing or empty secret | An error at startup. Verifiers also reject every request without a secret | `TestConfigErrors`, `TestHMAC`, `TestSharedSecret` |
| Old request sent again | Timestamps more than 5 minutes from now are rejected, if the provider signs one | `TestTimestampedHMAC` |
| Real event dropped because of a wrong key | Unclear keys are rejected, large numbers are read exactly, and joined values can't clash | `TestFromJSON`, `FuzzFromJSON`, `FuzzJoin`; `hookeeptest.Check` tests your own setup |
| Very large body | 413 above the limit, which is 1 MiB by default | `TestResponses`, `TestBodyLimitIsInclusive` |
| Too many requests | 503 above the limit, which is 100 at once by default | `TestConcurrencyLimit` |
| Slow or stalled clients blocking real webhooks | A request counts towards the limit only once its body has been read. Large bodies have a separate limit | `TestStalledClientsDoNotBlockWebhooks`, `TestStalledLargeBodies` |
| Panic in a handler | Recovered, and the response is 500 | `TestResponses`, `TestNoLeaksUnderMixedLoad` |
| Secrets or customer data in logs and responses | Never written, including the text of your errors and panics | `TestResponses`, `TestCustomErrorTextIsNotLogged`, `TestPrintingHidesSecretsAndPayloads` |
| Compromised dependency | None are used. CI actions are pinned to commits and have read-only access | The `lint` job in [ci.yml](../.github/workflows/ci.yml) |

## What your app must do

- **Set `ReadTimeout` on `http.Server`.** hookeep limits large bodies, but each open connection can still use up to 32 KiB or so. Limit connections with a reverse proxy if you expect abuse.
- **Use HTTPS.** Signatures don't hide the contents, and `SharedSecret` sends the secret itself.
- **Save each event only once**, using its source and key. An attacker who captured a request can send it again: within 5 minutes if the signature has a timestamp, at any time if it doesn't.
- **Prefer keys from the signed body.** Headers usually aren't signed, so an attacker can change them.
- **Confirm payments with the provider's API** before giving value, above all with `SharedSecret`.
- **Protect saved payloads.** They can contain personal data.
- **Expect log noise.** Each rejected request writes one warning, so an attacker can fill your logs. Rate limit the endpoint, or raise the log level, if that matters to you.

## What hasn't been done

Nobody other than the author of the code has reviewed its security yet.
