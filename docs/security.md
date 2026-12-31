# Security

A webhook endpoint is public, and anyone can send it a request. This page lists what hookeep protects against, the evidence for each claim, and what is left to your app.

## What hookeep does

| Threat | Protection | Evidence |
|---|---|---|
| Forged event | The signature is checked against the raw body before anything uses it | `TestHMAC`, `TestTimestampedHMAC`, `TestHMACRejectsEveryChangedByte`, `TestStandardWebhooks`, `TestEd25519`, `TestProviders`, `FuzzTimestampedHMAC`, `FuzzStandardWebhooks`; `TestResponses` checks the order of steps |
| Guessing a secret from response times | Signatures and secrets are compared with `hmac.Equal` | By code review: `matchHMAC` in [hmac.go](../hmac.go) and `matchSecret` in [sharedsecret.go](../sharedsecret.go) |
| Choosing a weaker signature | Only the configured algorithm and `v1` entries are accepted | `TestHMAC`, `TestTimestampedHMAC` |
| Missing or empty secret | An error at startup. So is a secret with a stray space or newline. Verifiers also reject every request without a secret | `TestConfigErrors`, `TestHMAC`, `TestSharedSecret`, `TestMissingSecrets` |
| Setup requests used to get text signed with your secret, or to show a page from your domain | Signed setup requests are answered only after the signature is checked. GET requests must carry your token. Replies are sent as plain text or JSON, and browsers are told not to guess another type | `TestSetup`, `TestSetupRequests` |
| Old request sent again | Timestamps more than 5 minutes from now are rejected, if the provider signs one | `TestTimestampedHMAC`, `TestHMACWithTimestampHeader`, `TestStandardWebhooks`, `TestOldRequests` |
| Real event dropped because of a wrong key | Unclear keys are rejected, large numbers are read exactly, and joined values can't clash | `TestFromJSON`, `FuzzFromJSON`, `FuzzJoin`; `hookeeptest.Check` tests your own setup |
| Very large body | 413 above the limit, which is 1 MiB by default, 25 MiB for GitHub and 3 MiB for Meta. Each source reads at most 4 bodies over 1 MiB at once | `TestResponses`, `TestBodyLimitIsInclusive`, `TestDeclaredSizeIsCheckedFirst`, `TestSourceBodyLimit`, `TestHugeBodiesAreLimited` |
| Too many requests | 503 above the limit, which is 100 at once for each source by default, so one provider can't block another | `TestConcurrencyLimit`, `TestSourcesDoNotBlockEachOther` |
| Slow or stalled clients blocking real webhooks | A request counts towards the limit only once its body has been read. Bodies over 32 KiB have separate limits. Clients that take over 10 seconds to send a body are disconnected, or a warning is logged if middleware prevents it | `TestStalledClientsDoNotBlockWebhooks`, `TestStalledLargeBodies`, `TestSlowClientsAreDisconnected`, `TestReadTimeoutDoesNotAffectHandlers` |
| Fields changed in a body that is only partly signed (OPay) | Every signed field is checked. Bodies that two JSON parsers could read differently are rejected | `TestOPay`, `FuzzOPay` |
| Guessing the URL of a provider that signs nothing (M-Pesa) | The URL must end in a secret of at least 32 characters, or the app doesn't start | `TestURLSecret`, `TestMpesaExpress`, `TestConfigErrors` |
| Secrets passed to handlers in headers | Handlers get only the headers named in `KeepHeaders`, and naming a signature or credential header is an error at startup | `TestKeepHeaders`, `TestKeepHeadersRefusesEverySignature` |
| Panic in a handler | Recovered, and the response is 500 | `TestResponses`, `TestNoLeaksUnderMixedLoad` |
| Secrets or customer data in logs and responses | Never written, including the text of your errors and panics | `TestResponses`, `TestCustomErrorTextIsNotLogged`, `TestPrintingHidesSecretsAndPayloads` |
| Metrics filled with made-up event types, or holding customer data | `Observe` gets the type only for verified events with a handler, and never gets secrets, payloads or keys | `TestObserve` |
| Secrets shown when you print or log a source or its configuration | Every printer sees a placeholder, even inside your own types | `TestPrintingHidesSecrets`, `TestPrintingHidesNestedSecrets` |
| A weaker check used by mistake | Weaker signatures have their own names, such as `PaystackDeprecated`, and are never a fallback | By code review |
| Compromised dependency | None are used. CI actions are pinned to commits and have read-only access | The `lint` job in [ci.yml](../.github/workflows/ci.yml) |

## What your app must do

- **Limit connections in your proxy if you expect abuse.** hookeep disconnects slow clients, but an attacker with many connections can keep opening new ones. That uses memory, and can get webhooks over 32 KiB rejected. No library inside your app can prevent it.
- **Set `ReadHeaderTimeout` and `ReadTimeout` on `http.Server`.** They also protect the rest of your app, and `ReadHeaderTimeout` covers the time before hookeep sees a request.
- **Allow for the memory that webhooks use.** hookeep limits large bodies, but each open connection can still use up to 32 KiB or so, and each source can hold 100 bodies of up to 1 MiB and 4 larger ones. Lower `MaxConcurrent` or `MaxBodyBytes` if your server has little memory.
- **Use HTTPS.** Signatures don't hide the contents, and `SharedSecret` sends the secret itself.
- **Save each event only once**, using its source and key. An attacker who captured a request can send it again: within 5 minutes if the signature has a timestamp, at any time if it doesn't. For GitHub and Shopify it can also change the ID, so make those handlers safe to repeat.
- **Prefer keys from the signed body.** Headers usually aren't signed, so an attacker can change them. That applies to the type and key from GitHub and Shopify, and to Shopify's shop name.
- **Confirm payments with the provider's API** before giving value, above all with `SharedSecret`, `URLSecret` and OPay, which signs only some fields.
- **Keep secret URLs out of logs.** With `URLSecret`, the secret is part of the address, which proxies and web servers often log.
- **Protect saved payloads.** They can contain personal data. Printing an `Event` hides its payload, but not if you keep it in an unexported field of your own type.
- **Expect log noise.** Each rejected request writes one warning, so an attacker can fill your logs. Rate limit the endpoint, or raise the log level, if that matters to you.

## What hasn't been done

Nobody other than the author of the code has reviewed its security yet.
