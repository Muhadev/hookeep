# Adding a provider

For any provider, find three things in its webhook docs: how it signs requests, where the event type is, and what identifies an event.

There are ready-made examples for [Stripe](../examples/quickstart/main.go), [Paystack](../examples/paystack/main.go) and [Flutterwave](../examples/flutterwave/main.go).

## 1. The signature

| The provider sends | Use |
|---|---|
| A signature of the body | `HMAC` |
| `t=...,v1=...`, a signature of a timestamp and the body | `TimestampedHMAC` |
| The secret itself | `SharedSecret`. Use it only if there is no signature |
| Anything else | `VerifierFunc` |

GitHub, for example, signs the body:

```go
config := hookeep.SourceConfig{
	Name: "github",
	Verifier: hookeep.HMAC{
		Header:    "X-Hub-Signature-256",
		Prefix:    "sha256=",
		Algorithm: hookeep.SHA256,
		Encoding:  hookeep.Hex,
		Secrets:   hookeep.NewSecrets(os.Getenv("GITHUB_WEBHOOK_SECRET")),
	},
	Type: hookeep.FromHeader("X-GitHub-Event"),
	Key:  hookeep.FromHeader("X-GitHub-Delivery"),
}
```

For other schemes, write a function. This one verifies [Standard Webhooks](https://www.standardwebhooks.com), which many providers use:

```go
func standardWebhooks(secret string) (hookeep.Verifier, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil || len(key) == 0 {
		return nil, errors.New("webhook secret is missing or not valid")
	}
	return hookeep.VerifierFunc(func(_ context.Context, r hookeep.Request) error {
		id, timestamp := r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp")
		seconds, err := strconv.ParseInt(timestamp, 10, 64)
		if err != nil || time.Since(time.Unix(seconds, 0)).Abs() > 5*time.Minute {
			return errors.New("bad timestamp")
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(id + "." + timestamp + "."))
		mac.Write(r.Body)
		want := mac.Sum(nil)
		for signature := range strings.FieldsSeq(r.Header.Get("webhook-signature")) {
			encoded, ok := strings.CutPrefix(signature, "v1,")
			if !ok {
				continue
			}
			got, err := base64.StdEncoding.DecodeString(encoded)
			if err == nil && hmac.Equal(got, want) {
				return nil
			}
		}
		return errors.New("no matching signature")
	}), nil
}
```

In your own verifier, always:

- Compare signatures with `hmac.Equal`, never with `==`.
- Reject requests if the secret is empty.
- Check the timestamp, if there is one.

## 2. The event type

Read it with `FromJSON("type")` or `FromHeader("X-Event")`. For a nested field, list each name: `FromJSON("event", "type")`.

## 3. The key

The key identifies an event, so your app can tell a resent event from a new one. **A wrong key makes your app drop real events**, so choose it carefully. It must be:

- **the same** each time the provider resends the event
- **different** for every other event you handle from that provider

An event ID in the body is best. If there isn't one, combine fields:

```go
key := hookeep.Join(
	hookeep.FromJSON("event"),
	hookeep.FromJSON("data", "id"),
)
```

Avoid these mistakes:

| Key | Problem |
|---|---|
| A customer or order ID alone | One order has many events, and all but the first would be dropped |
| An ID and type, when the same event type can repeat for that ID | Later updates would be dropped. Add a field that changes, such as the status |
| The time the request was sent | It changes when the event is resent, so the event is processed twice |

A header such as GitHub's delivery ID works, but usually isn't signed. Someone who captured a request could change it, so make those handlers safe to repeat.

## 4. Test it

Record a few webhooks from the provider's test mode, and check them with `hookeeptest.Check`, as shown in the [README](../README.md#testing-your-setup). Include two events of the same type and, if you can, a resent one.
