# Adding a provider

The [providers](../providers/providers.go) package has ready-made configurations. The [README](../README.md#providers) lists them. This guide is for providers that aren't there.

Find three things in the provider's webhook docs: how it signs requests, where the event type is, and what identifies an event.

## 1. The signature

| The provider sends | Use |
|---|---|
| A signature of the body | `HMAC` |
| A signature of the body and a timestamp from another header | `HMAC` with `Timestamp` |
| `t=...,v1=...`, a signature of a timestamp and the body | `TimestampedHMAC` |
| `webhook-id`, `webhook-timestamp` and `webhook-signature` headers | `StandardWebhooks` |
| An Ed25519 signature, checked with a public key | `Ed25519` |
| The secret itself | `SharedSecret`. Use it only if there is no signature |
| Nothing at all | `URLSecret`, with a secret at the end of your URL. It is the weakest option, so confirm everything through the provider's API |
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

For other schemes, write your own verifier. This one is for a provider that signs the full address of your webhook followed by the body:

```go
func signedAddress(address, secret string) hookeep.Verifier {
	secrets := hookeep.NewSecrets(secret)
	verify := func(_ context.Context, r hookeep.Request) error {
		if err := secrets.Validate(); err != nil {
			return err
		}
		got, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Acme-Signature"))
		if err != nil {
			return errors.New("signature is not valid base64")
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(address))
		mac.Write(r.Body)
		if !hmac.Equal(got, mac.Sum(nil)) {
			return errors.New("signature doesn't match")
		}
		return nil
	}
	return acmeVerifier{verify, secrets}
}

type acmeVerifier struct {
	hookeep.VerifierFunc
	secrets hookeep.Secrets
}

// Validate stops the app at startup if the secret is missing.
func (v acmeVerifier) Validate() error { return v.secrets.Validate() }
```

In your own verifier, always:

- Compare signatures with `hmac.Equal`, never with `==`.
- Reject requests if the secret is empty, and add a `Validate` method so that the app doesn't start without it.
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

If there is nothing to combine, `BodyHash()` uses a hash of the whole body. It only works if every body contains something that changes, such as the time of the event, and the provider resends events without changing a byte.

## 4. Setup requests

Some providers check that the URL is yours before they send events. Answer them with the `Setup` field:

- `Post` is for requests that are signed like events. It runs only after the signature has been checked.
- `Get` is for GET requests. They aren't signed, so **anyone can send one**. Check the token the provider sends, and never use a secret to compute the reply.

```go
setup := hookeep.Setup{
	Get: func(_ context.Context, r hookeep.Request) (hookeep.Reply, error) {
		query := r.URL.Query()
		token := os.Getenv("ACME_VERIFY_TOKEN")
		if token == "" || !hmac.Equal([]byte(query.Get("token")), []byte(token)) {
			return hookeep.Reply{}, errors.New("wrong token")
		}
		return hookeep.Reply{Body: []byte(query.Get("challenge"))}, nil
	},
}
```

## 5. Large webhooks and useful headers

The body limit protects your server's memory, because a body must be read before its signature can be checked. If the provider's docs say it sends webhooks over 1 MiB, set `MaxBodyBytes` on the source to their maximum.

If your handler needs something that is only in a header, name it in `KeepHeaders` and read it from `event.Header`. Headers usually aren't signed, so don't rely on them for anything sensitive, and never list one that holds a secret.

## 6. Test it

Record a few webhooks from the provider's test mode, and check them with `hookeeptest.Check`, as shown in the [README](../README.md#testing). Include two events of the same type and, if you can, a resent one.
