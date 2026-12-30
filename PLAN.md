# hookeep: phase plan to v0.1

hookeep is a Go library that receives, verifies and reliably processes webhooks from any provider, inside the developer's own app.

Letters (A to L) are the work pieces and R1 to R10 are the requirements from the project brief. Items marked **new** were added to the brief; see [Additions to the brief](#additions-to-the-brief).

## Phases at a glance

| Phase | Pieces | Size | What a developer can use at the end | Release |
|---|---|---|---|---|
| 0. Design and foundations | A, CI part of L | S | A README and example to react to | none |
| 1. Receive and verify | B, C, D | L | A secure webhook endpoint, no storage | none |
| 2. Prove it's generic | J | M | Paystack, Stripe and Flutterwave examples | `v0.1.0-alpha.1`, **stop 1** |
| 3. Background processing | E, F, G | XL | Dedupe, workers and retries, in memory | none |
| 4. Recovery and replay | H | M | Replay and stuck-event recovery, in memory | `v0.1.0-alpha.2`, **stop 2** |
| 5. Postgres | I | L | Events that survive a crash | `v0.1.0-beta.1` |
| 6. Prove reliability and security | K | M | Evidence for the promises | `v0.1.0-beta.2` |
| 7. Launch | rest of L | M | Documented, supported v0.1 | `v0.1.0`, **stop 3** |

Phases 3 and 5 are the hardest because of concurrency. E, F and G share a phase because a store with no worker saves events that nothing processes.

**Stop 2 is not safe for production.** With the memory store, hookeep answers 200 and then holds the event only in RAM, so a restart loses it and the provider will not resend. Its docs must say "development and tests only". Until Phase 5, the production option is no storage, where a failed handler returns 500 and the provider resends.

## Decisions

| Decision | Choice | Why |
|---|---|---|
| Name | `hookeep` | The brief also spells it `hookkeep`; the repo is `hookeep` |
| Module path | `github.com/muhadev/hookeep`, all lowercase | Go import paths are case-sensitive, so pick one spelling and never change it |
| Licence | MIT | Already in the repo and detected by GitHub |
| Go version | `go 1.26`, tested on 1.26 and 1.27 | The two supported releases |
| Retries | 10 retries over about 24 hours, configurable | See below |
| Worker | Write our own, don't build on River | See below |
| Postgres access | `database/sql`, in its own nested module | The core stays standard library only, and users choose their driver |

### Retry schedule

First attempt immediately, then retries after 5s, 30s, 2m, 10m, 30m, 1h, 2h, 4h, 6h and 10h. That is 23h 43m in total, with 10% random jitter so failures don't all retry together. After the tenth retry the event is marked dead.

| Product | Default |
|---|---|
| Standard Webhooks (example schedule for senders) | 10 attempts over about 76 hours |
| River | 25 attempts over about 3 weeks |
| Asynq | 25 retries |
| **hookeep** | 11 attempts over about 24 hours |

There is no single convention. 24 hours suits payment events, where a failure should reach a person quickly, and replay covers longer outages. A handler can also return a "don't retry" error to mark the event dead at once.

### Why not River

- It needs a database, so it can't provide the in-memory mode, and it breaks the "standard library only" rule for the core.
- It would tie hookeep's public behaviour to another pre-1.0 project's schema and releases.
- It is MPL-2.0, which is usable but adds a second licence for adopters to review.

We copy its proven ideas instead: claiming rows with `FOR UPDATE SKIP LOCKED`, growing delays and rescue of stuck jobs. Teams already on River can use hookeep without storage and enqueue a River job in their handler. We'll document that recipe.

## Security model

hookeep is a public, unauthenticated endpoint inside someone's app, often handling payments. These rules apply in every phase.

| Threat | Rule |
|---|---|
| Forged event | Verify the raw bytes before parsing, routing or saving. Compare in constant time. There is no silent "skip verification" option |
| Misconfiguration | An empty secret or missing verifier is an error at startup, never at request time |
| Replayed request | Reject timestamps more than 5 minutes off, in either direction. Without a signed timestamp, only dedupe protects |
| Dedupe bypass | Take the key from signed content where possible. An attacker can change an unsigned header on a captured request |
| Dropped real events | Keys are unique per source, never global. Missing, empty or oversized keys return 400 and are never guessed |
| Resource exhaustion | Limit body size, key length, signatures checked per request and concurrent requests. Document the `http.Server` timeouts to set |
| Leaks | Never log secrets, signatures, payloads, or handler error and panic text, which often contain payload data. Response bodies are generic |
| Data at rest | Payloads can hold personal data. Document this, and let developers purge it |
| Supply chain | No core dependencies, pinned CI actions, least-privilege CI tokens |

Request order, fixed and tested: method, concurrency limit, body limit, verify, extract type, route, extract key, save, respond. The key is read after routing so that ignored event types with a different shape get 200, not a 400 that makes the provider resend them.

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
- Every storage-free row of the response table has a test.
- Changing any byte of a signed body returns 401.
- A bad signature never reaches extraction, routing or a handler.
- A test with marker secrets and payloads finds none of them in logs or responses.

## Phase 2: Prove it's generic (J), stop 1

**Build**
- Runnable examples for the three providers, configured only through the public API.
- The test helper from the risk list: give it a source and sample webhooks, and it reports signature results, types, keys and any key collisions.

| Provider | Signature | Watch out for |
|---|---|---|
| Stripe | `Stripe-Signature`: timestamp plus `v1` HMAC-SHA256 | Several signatures during rotation. Ignore every scheme except `v1`. Dedupe on the event `id` |
| Paystack | New `Paystack-Signature`: timestamp plus `v1` HMAC-SHA512. Old `X-Paystack-Signature` is deprecated | Support both during migration. The old one is keyed with the account's API secret key. We found no documented event ID, so expect a composite key |
| Flutterwave | v4 `flutterwave-signature`: HMAC-SHA256. v3 `verif-hash`: the shared secret itself | Its v4 docs contradict themselves, so test against a real delivery. Neither has a signed timestamp. Re-query the transaction before giving value |

Provider details came from search results over the official docs, not a full reading. Confirm each one against a real test-mode delivery, and strip secrets and personal data before committing it as a fixture.

**Done when**
- All three work with no provider-specific code in the core.
- A new user handles a first webhook in under 10 minutes, timed with a real person.

**Gate:** tag `v0.1.0-alpha.1` and get feedback from outside developers. If nobody wants it, stop or change direction here. At the latest, have their answers before Phase 5.

## Phase 3: Background processing (E, F, G)

Build in this order, each step merged separately.

1. **Store interface and shared tests (E).** Save if new, claim, complete, fail, mark dead. Before fixing the interface, write a throwaway Postgres version of save and claim. An interface shaped only by the memory store is likely to need redoing in Phase 5.
2. **Memory store (F).** Passes the shared tests, with a size limit. When full it returns an error, so the provider gets a 500 and resends.
3. **Worker (G).** Worker pool, handler timeout, retry schedule, dead state, graceful shutdown.

**Rules the shared tests enforce**
- Saving is one atomic step on (source, key), never "check, then insert".
- Every claim has an expiry and a fresh random token. Complete and fail need the current token, so a slow worker can't overwrite a newer result.
- The claim lasts longer than the handler timeout.
- An attempt counts when claimed, not when it fails. An event that crashes the app therefore still ends up dead instead of looping forever.
- A saved event whose handler no longer exists is retried and then dead, never marked done.

The token protects the stored state, not side effects: two handlers can still overlap. Pass the event key to handlers so they can make their own work idempotent.

**Done when**
- 100 concurrent copies of one event are saved once.
- The same key from two sources is saved twice.
- A save failure returns 500, and 200 is sent only after a successful save.
- Shutdown stops claiming, waits for running handlers until its deadline, then cancels them and leaves their events claimable.
- Retry tests use a fake clock and don't sleep.

## Phase 4: Recovery and replay (H), stop 2

**Build**
- Return events with expired claims to the queue.
- Replay done or dead events by ID, or by filter with a required limit.
- List and inspect events, with payloads left out unless asked for.
- Purge old events (**new**).

**Security**
- Replay repeats side effects such as crediting an account. Make it an explicit call, record that it happened, and never expose it over HTTP. Who may call it is the developer's decision.
- Replay skips the timestamp check, because the event was verified on arrival.
- Purge removes the payload first and keeps the key longer. Paystack retries for up to 72 hours, and Stripe events can reportedly be resent for up to 30 days. Deleting a key too early turns a late copy into a new event.

**Done when**
- An abandoned claim is picked up after it expires, and the old token is rejected.
- Replaying an event that is currently running is refused.
- The docs say "development and tests only" for the memory store.

Tag `v0.1.0-alpha.2`.

## Phase 5: Postgres (I)

**Build**
- Nested module using `database/sql`, passing the same shared tests with no exceptions.
- A unique constraint on (source, key), and claims with `FOR UPDATE SKIP LOCKED`.
- Plain SQL migrations the developer runs. Starting the app never changes their schema.
- Use the database's clock for claims, so servers with different clocks agree.

**Security**
- Parameterised queries only. Validate and quote any configurable schema or table name.
- Document the minimum database permissions, with separate roles for migrations and runtime.
- Keep handler error text out of the database by default, since it can contain payload data.
- Document encryption options and backups for stored payloads.

**Done when**
- The shared tests pass on every Postgres version we claim to support.
- Several app instances share one database without two live claims on one event.
- Losing the database mid-request returns 500, and workers resume when it returns.

Tag `v0.1.0-beta.1`.

## Phase 6: Prove reliability and security (K)

**Build**
- Crash test: kill the process (`SIGKILL`) at random points, repeatedly, while events arrive.
- Duplicate test: 100 copies spread across several instances.
- Load test: publish throughput and latency with the hardware used, and check for memory and goroutine leaks.
- Fault tests: slow database, dropped connections, handlers that hang or panic.
- Security pass: longer fuzzing, a check of every row in the security model, and a review by someone who didn't write the code.

**Done when**
- Every event answered with 200 is done, dead or still queued after each crash run. None is missing.
- Every security rule links to the test or doc that covers it.
- No high-severity finding is open.

Tag `v0.1.0-beta.2`.

## Phase 7: Launch (rest of L), stop 3

**Build**
- Guides: quick start, choosing a key, writing idempotent handlers, rotating secrets, going to production, using River.
- Release workflow with protected tags. Tag the core first, then the Postgres module that requires it.
- Changelog, supported versions and how to report a vulnerability.

**Done when**
- All success checks in the brief pass, including three outside developers who have used it.
- A fresh project can install both modules from the public Go proxy and run the quick start.

Tag `v0.1.0`.

## Additions to the brief

These were agreed after the brief was written.

| Addition | Phase | Why |
|---|---|---|
| Several secrets per source | 1 | Stripe and Paystack send several signatures while a secret is rotated |
| Return 405 for anything but POST | 1 | Missing from the response table |
| Return 503 when at the concurrency limit | 1 | Protects the host app, and the provider resends |
| R11: purge payloads and old keys | 4 | Otherwise personal data is kept forever |

## Your next steps

1. Show the README to two Go developers and ask them to explain what hookeep does. This closes Phase 0.
2. Turn on private vulnerability reporting in the repo's security settings. It is currently off.
3. Create test-mode accounts for the three providers, ready for Phase 2.

## Sources

- [Standard Webhooks specification](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md)
- [River retry policy](https://github.com/riverqueue/river/blob/master/retry_policy.go) and [Asynq defaults](https://github.com/hibiken/asynq/blob/master/client.go)
- [Stripe webhooks](https://docs.stripe.com/webhooks) and [resend windows (Hookdeck)](https://hookdeck.com/webhooks/stripe/guide-duplicates-ordering-retries-timeouts)
- [Paystack webhooks](https://paystack.com/docs/v2/developer-tools/integration/webhooks)
- [Flutterwave webhooks](https://developer.flutterwave.com/docs/webhooks)
