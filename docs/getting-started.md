# Getting started

Receive your first webhook on your own computer. You need Go 1.26 or newer, `curl` and `openssl`. You don't need an account with any provider.

## 1. Create a project

```bash
mkdir webhooks && cd webhooks && go mod init example.com/webhooks
```

```bash
go get github.com/muhadev/hookeep
```

## 2. Add the code

Copy the [quickstart example](../examples/quickstart/main.go) into `main.go`. It receives Stripe's `invoice.paid` event.

## 3. Run it

The secret can be any text for now. With Stripe, you would use the endpoint's signing secret from the dashboard.

```bash
STRIPE_WEBHOOK_SECRET=test-secret go run .
```

## 4. Send a webhook

In a second terminal, sign a request the way Stripe does and send it:

```bash
body='{"id":"evt_1","type":"invoice.paid","data":{"object":{"id":"in_1"}}}'
now=$(date +%s)
signature=$(printf '%s' "$now.$body" | openssl dgst -sha256 -hmac test-secret | sed 's/.* //')
curl -i -H "Stripe-Signature: t=$now,v1=$signature" -d "$body" http://localhost:8080/webhooks/stripe
```

You get `200 OK`, and the first terminal prints `invoice in_1 is paid`.

Now send the last command again with a different `-d` value. You get `401 Unauthorized`, and the log says `signature doesn't match`.

## If it doesn't work

hookeep sends short, generic responses, so look for the reason in your app's log.

| You see | Likely cause |
|---|---|
| `a secret is empty` at startup | The environment variable isn't set |
| 401, `signature doesn't match` | Wrong secret, a test secret used with live webhooks, or something changed the body on its way to your app |
| 401, `header is missing` | Wrong header name, or a proxy removed the header |
| 401, `timestamp is too far from the current time` | An old request, or your server's clock is wrong |
| 400, `can't read the event type` or `key` | The JSON path or header name is wrong |
| 200, but your handler didn't run | No handler for that event type. Turn on debug logs to see the type |

## Next

- [Add another provider](adding-a-provider.md)
- [Go to production](production.md)
