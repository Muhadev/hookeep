# hookeep: phase plan

hookeep is a Go library that receives, verifies and reliably processes webhooks from any provider, inside the developer's own app.

Letters (A to L) are the work pieces and R1 to R10 are the requirements from the project brief. Items marked **new** were added to the brief; see [Additions to the brief](#additions-to-the-brief).

## Scope change

The brief had hookeep save events, process them in the background, retry and replay (E to I, R5 to R9, and most of K). **These are out of v0.1.** The database and workers belong to the developer's app. hookeep verifies each webhook and hands it to a handler, and the README shows how to save it safely.

This is how libraries that only receive webhooks usually work, for example [go-playground/webhooks](https://github.com/go-playground/webhooks). If early users ask for storage, it can come later as a separate package without changing the core. The earlier design is in this file's Git history.

R10 (finish running handlers before shutting down) needs no code: handlers run during the request, so `http.Server.Shutdown` already waits for them.

## Phases at a glance

| Phase | Pieces | What a developer can use at the end | Release |
|---|---|---|---|
| 0. Design and foundations | A, CI part of L | A README and example to react to | none |
| 1. Receive and verify | B, C, D | A secure webhook endpoint | none |
| 2. Prove it's generic | J | Stripe, Paystack and Flutterwave examples, and a test helper | `v0.1.0-alpha.1` |
| 3. Prove reliability and security | the parts of K that still apply | Evidence for the promises | `v0.1.0-beta.1` |
| 4. Launch | rest of L | Documented, supported v0.1 | none |
| 5. More providers | **new** | One-line setup for common providers | `v0.1.0` |
| 6. African payments | **new** | OPay, M-Pesa Express, and more Paystack and Flutterwave events | `v0.1.0` |
| 7. Developer tools | **new** | Signed test webhooks and metrics | `v0.2.0` |

## Decisions

| Decision | Choice | Why |
|---|---|---|
| Name | `hookeep` | The brief also spells it `hookkeep`; the repo is `hookeep` |
| Module path | `github.com/muhadev/hookeep`, all lowercase | Go import paths are case-sensitive, so pick one spelling and never change it |
| Licence | MIT | Already in the repo and detected by GitHub |
| Go version | `go 1.26`, tested on 1.26 and 1.27 | The two supported releases |
| Store and worker | The developer's, not hookeep's | See [Scope change](#scope-change) |

## Security model

hookeep is a public, unauthenticated endpoint inside someone's app, often handling payments. These rules apply in every phase.

**Security controls fail closed.** Missing or invalid configuration stops the app at startup. It never weakens or skips a check. This holds for every provider, so limits and the order of steps live in the shared receiver, and a provider's configuration only says how to verify, and where the type and key are.

| Threat | Rule |
|---|---|
| Forged event | Verify the raw bytes before parsing or routing. Compare in constant time. There is no silent "skip verification" option |
| Misconfiguration | An empty secret or missing verifier is an error at startup, never at request time |
| Replayed request | Reject timestamps more than 5 minutes off, in either direction. Without a signed timestamp, only the app's duplicate check protects |
| Dedupe bypass | Take the key from signed content where possible. An attacker can change an unsigned header on a captured request |
| Dropped real events | Keys are unique per source, never global. Missing, empty or oversized keys return 400 and are never guessed |
| Resource exhaustion | Limit body size, key length, signatures checked per request and concurrent requests. Document the `http.Server` timeouts to set |
| Leaks | Never log secrets, signatures, payloads, or handler error and panic text, which often contain payload data. Response bodies are generic |
| Supply chain | No core dependencies, pinned CI actions, least-privilege CI tokens |

Request order, fixed and tested: method, body limit, concurrency limit, verify, extract type, route, extract key, handle, respond. The key is read after routing so that ignored event types with a different shape get 200, not a 400 that makes the provider resend them.

**Definition of done for every phase:** tests pass with `-race` on Go 1.26 and 1.27; `go vet`, `staticcheck` and `govulncheck` are clean; every new public name has a doc comment; the log-leak test passes; and the change has had a security review.

## Phase 0: Design and foundations (A)

**Build**
- README with a complete example, written before the code. State "at-least-once: your handler may run twice" near the top.
- `go.mod`, package layout and `SECURITY.md`. Turn on GitHub private vulnerability reporting.
- CI from day one, not at the end: both Go versions, race detector, linters, `govulncheck`, and a check that the core has no dependencies.
- API choices that are costly to change later: handler signature, how sources are registered, and which errors mean "retry" or "give up".

**Done when**
- The example compiles against stub types.
- Two Go developers can explain what it does from the README alone.

## Phase 1: Receive and verify (B, C, D)

**Build**
- B: `net/http` handler, 1 MiB default body limit, routing by event type, the brief's response rules.
- C: HMAC (SHA-256 and SHA-512, hex and base64), timestamped HMAC, shared secret and custom verifiers. Each accepts several secrets so they can be rotated without downtime (**new**).
- D: type and key from JSON, headers or a function, plus composite keys such as type + ID.

**Security**
- Accept only the configured algorithm and signature version, so an attacker can't pick a weaker one.
- Ship the shared-secret verifier with a warning: it proves the sender knows the secret but not that the body is unchanged.
- Read JSON numbers exactly. Large IDs rounded through `float64` could collide and drop real events.
- Recover handler panics and return 500.
- Fuzz the signature header parser and the extractors.

**Done when**
- Every row of the response table has a test.
- Changing any byte of a signed body returns 401.
- A bad signature never reaches extraction, routing or a handler.
- A test with marker secrets and payloads finds none of them in logs or responses.

## Phase 2: Prove it's generic (J)

**Build**
- Runnable examples for the three providers, configured only through the public API.
- `hookeeptest`, the test helper from the risk list: give it a source and sample webhooks, and it reports rejected samples, types, keys and key collisions.

| Provider | Signature | Watch out for |
|---|---|---|
| Stripe | `Stripe-Signature`: timestamp plus `v1` HMAC-SHA256 | Several signatures during rotation. Ignore every scheme except `v1`. Dedupe on the event `id` |
| Paystack | New `Paystack-Signature`: timestamp plus `v1` HMAC-SHA512. Old `X-Paystack-Signature` is deprecated | Support both during migration. The old one is keyed with the account's API secret key. We found no documented event ID, so expect a composite key |
| Flutterwave | v4 `flutterwave-signature`: HMAC-SHA256. v3 `verif-hash`: the shared secret itself | Its v4 docs contradict themselves on verification, and call the event ID both `id` and `webhook_id`. Test against a real delivery. Neither has a signed timestamp. Re-query the transaction before giving value |

Provider details came from search results over the official docs, not a full reading. Confirm each one against a real test-mode delivery, and strip secrets and personal data before committing it as a fixture.

**Done when**
- [x] All three are configured with no provider-specific code in the core, and pass tests with samples built from the docs.
- [ ] Each one has accepted a real test-mode delivery.
- [ ] A new user handles a first webhook in under 10 minutes, timed with a real person.

**Gate:** tag `v0.1.0-alpha.1` and get feedback from outside developers. If nobody wants it, stop or change direction here.

## Phase 3: Prove reliability and security (K)

**Build**
- Load test: publish throughput and latency with the hardware used, and check for memory and goroutine leaks.
- Fault tests: slow and dropped connections, and handlers that hang or panic.
- Test that `http.Server.Shutdown` waits for running handlers.
- Test the README's save example against a real Postgres: 100 copies of one event sent at once are saved once.
- Security pass: longer fuzzing, a check of every row in the security model, and a review by someone who didn't write the code.

**Done when**
- [x] Every security rule links to the test or doc that covers it: [docs/security.md](docs/security.md).
- [x] Load, leak, fault, shutdown and Postgres tests pass: [docs/benchmarks.md](docs/benchmarks.md).
- [ ] Someone who didn't write the code has reviewed its security.
- [x] No known high-severity finding is open. One was found and fixed: a few stalled connections could block every webhook.

Tag `v0.1.0-beta.1`.

## Phase 4: Launch (rest of L)

**Build**
- [x] Guides: getting started, adding a provider (including choosing a key), going to production (including replacing secrets).
- [x] Changelog, contributor notes, supported versions and how to report a vulnerability.
- [x] Release workflow. It has not run yet, because nothing has been tagged.

**Done when**
- [ ] The open items in Phases 2 and 3 are closed.
- [ ] `v*` tags are protected in the repo settings.
- [ ] Three outside developers have used it.
- [ ] A fresh project can install it from the public Go proxy and run the quick start.

Phase 5 comes before the `v0.1.0` tag.

## Phase 5: More providers

Added after comparing hookeep with similar libraries. Its gaps were ready-made providers, Ed25519 and setup requests.

**Build**
- [x] Setup requests for Meta, Slack, Zoom and Discord.
- [x] Built-in Standard Webhooks and Ed25519 verifiers, and HMAC with a timestamp from another header.
- [x] A `providers` package. The core has no provider code.

**Security**
- Answer a signed setup request only after checking its signature. Zoom's reply is made with the secret, so answering anyone would let strangers get text signed.
- GET setup requests can't be signed, so they must carry the developer's token.

**Open questions**
- Zoom doesn't say whether resent events get a new timestamp. If they don't, those sent more than 5 minutes later are rejected. The limit stays at 5 because [Zoom's own code](https://github.com/zoom/rtms) uses it.
- Zoom, Meta and Discord document no event ID, so their key is a hash of the body. This is right only if they resend the same bytes.

**Done when**
- [x] Every provider passes tests with samples built from its docs and signed with `openssl`.
- [ ] Each one has accepted a real delivery, or its docs say that it hasn't.

Tag `v0.1.0` once this and the open items in Phases 2 to 4 are done.

## Phase 6: African payments

The plan was to wait for feedback on v0.1 first. It was brought forward, so it ships in `v0.1.0` too.

**Build**
- [x] OPay, for callbacks with a signature in the body.
- [x] M-Pesa Express (STK push).
- [x] Paystack and Flutterwave v3 events without a `data.id`, such as refunds and subscriptions. The first version of these keys would have rejected them.

**Decisions**
- **M-Pesa signs nothing.** hookeep supports it only with a long secret in the URL, checked at startup, and says plainly that the payment must be confirmed through Safaricom's API.
- M-Pesa C2B is left out, because it expects a reply that handlers can't give.
- OPay's newer callbacks, signed in a header, are left out. Its docs don't make clear which payments use them or how the timestamp is written.
- OPay signs a few values, not the raw body, so bodies with repeated fields are rejected.
- If it isn't certain that a key is unique, use a hash of the body. The worst case is then an event handled twice, not a real event dropped.

**Done when**
- [x] Tests pass with samples built from the docs and signed with `openssl`.
- [ ] Each one has accepted a real delivery, or its docs say that it hasn't.

## Phase 7: Developer tools

**Build**
- [x] `hookeeptest.NewRequest` signs test webhooks, so developers can test handlers without a provider.
- [x] `Config.Observe` reports outcomes for metrics.

**Security**
- Signing is reachable only from `hookeeptest`, so an app can't use a verifier to sign by accident. Ed25519 test keys are random for each test: a fixed one could end up in production, and anyone could then forge webhooks.
- `Observe` never gets secrets, payloads or keys. It gets the event type only for verified events with a handler, so strangers can't flood the metrics.

**Done when**
- [x] Every ready-made provider accepts a request made by `NewRequest`, and rejects the same request without its signature.
- [x] Every outcome has a test.

Still out of scope: storage, workers and sending webhooks.

## Additions to the brief

These were agreed after the brief was written.

| Addition | Phase | Why |
|---|---|---|
| Several secrets per source | 1 | Stripe and Paystack send several signatures while a secret is rotated |
| Return 405 for anything but POST | 1 | Missing from the response table |
| Return 503 when at the concurrency limit | 1 | Protects the host app, and the provider resends |

## Your next steps

1. Show the README to two Go developers and ask them to explain what hookeep does. This closes Phase 0.
2. Turn on private vulnerability reporting in the repo's security settings. It is currently off.
3. Send a test-mode webhook from each provider to its example.

## Sources

- [Standard Webhooks specification](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md)
- [Stripe webhooks](https://docs.stripe.com/webhooks)
- [Paystack webhooks](https://paystack.com/docs/v2/developer-tools/integration/webhooks)
- [Slack: request URLs](https://docs.slack.dev/apis/events-api/using-http-request-urls/)
- [Zoom webhooks](https://developers.zoom.us/docs/api/webhooks/)
- [Meta webhooks](https://developers.facebook.com/docs/graph-api/webhooks/getting-started/)
- [Discord webhook events](https://docs.discord.com/developers/events/webhook-events)
- [OPay: callback signature](https://documentation.opaycheckout.com/callback-signature)
- [M-Pesa Express](https://developer.safaricom.co.ke/apis/MpesaExpressSimulate)
- [Paystack refunds](https://paystack.com/docs/payments/refunds/) and [subscriptions](https://paystack.com/docs/payments/subscriptions/)
- [Shopify: verify deliveries](https://shopify.dev/docs/apps/build/webhooks/verify-deliveries)
- [Hookdeck's webhook notes](https://github.com/hookdeck/webhook-skills), a second source for most providers
- [Flutterwave webhooks](https://developer.flutterwave.com/docs/webhooks) and [Hookdeck's notes on them](https://github.com/hookdeck/webhook-skills/blob/main/skills/flutterwave-webhooks/SKILL.md)
