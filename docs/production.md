# Going to production

## Checklist

- [ ] Your endpoint uses HTTPS.
- [ ] `http.Server` has `ReadHeaderTimeout` and `ReadTimeout` set.
- [ ] Handlers save the event and return quickly. Providers give up on slow responses and send the event again.
- [ ] Each event is saved once, using its source and key. See [Saving and processing events](../README.md#saving-and-processing-events).
- [ ] Your handlers pass tests that use `hookeeptest.NewRequest`.
- [ ] You have checked your source against recorded webhooks with `hookeeptest.Check`.
- [ ] Payments are confirmed through the provider's API before you give value.
- [ ] Your server's clock is synchronised, or valid timestamps will be rejected.
- [ ] You have read [what your app must do](security.md#what-your-app-must-do).

## Stopping the app

Handlers run during the request, so Go's `Shutdown` waits for them:

```go
func serve(server *http.Server) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	failed := make(chan error, 1)
	go func() { failed <- server.ListenAndServe() }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}

	timeout, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return server.Shutdown(timeout)
}
```

`serve` returns `nil` after a clean stop.

## Replacing a secret

A source can accept the old and new secrets at the same time:

```go
secrets := []string{os.Getenv("STRIPE_WEBHOOK_SECRET")}
if old := os.Getenv("STRIPE_WEBHOOK_SECRET_OLD"); old != "" {
	secrets = append(secrets, old)
}
verifier := hookeep.TimestampedHMAC{
	Header:    "Stripe-Signature",
	Algorithm: hookeep.SHA256,
	Secrets:   hookeep.NewSecrets(secrets[0], secrets[1:]...),
}
```

1. Create the new secret in the provider's dashboard, and keep the old one active if you can.
2. Deploy with the new secret in `STRIPE_WEBHOOK_SECRET` and the old one in `STRIPE_WEBHOOK_SECRET_OLD`.
3. Once the provider signs only with the new secret, remove the old one and deploy again.

If the old secret was leaked, don't keep it. Remove it at once, and let the provider resend anything you reject.

If the provider can't keep the old secret active, webhooks sent between steps 1 and 2 are rejected. The provider will resend them.

## Behind a proxy

- The proxy must pass the body and the signature header through unchanged.
- Its body size limit should be at least hookeep's, which is 1 MiB by default.
- To restrict requests to a provider's published IP addresses, do it in the proxy. Verify signatures as well.

## What to watch

hookeep logs to `slog`. Useful alerts:

| Log message | Meaning |
|---|---|
| `verification failed`, many at once | A secret changed, or someone is sending fake webhooks |
| `can't read the event type` or `key` | The provider changed its format. The provider will keep resending these |
| `handler failed` | Your handler returned an error, and the provider will resend |
| `handler failed permanently` | Your handler returned a `Permanent` error, and the event will not be resent |
| `too many at once` | Handlers are too slow, or `MaxConcurrent` is too low |

For metrics, set `Observe`. It is called once for each request, with the source, event type, outcome, status and duration. This example uses Go's `expvar`:

```go
webhooks := expvar.NewMap("webhooks")
keeper, err := hookeep.New(hookeep.Config{
	Observe: func(_ context.Context, r hookeep.Result) {
		webhooks.Add(r.Source+"."+string(r.Outcome), 1)
	},
})
```

It never receives secrets, payloads or keys. The type is only set for verified events that have a handler, so nobody can fill your metrics with made-up types. The outcomes are listed in [observe.go](../observe.go).

The text of your own errors isn't logged, because it may contain customer data. Log what you need inside your handler.
