// Package providers has ready-made configurations for common webhook providers.
//
//	source, err := keeper.Source(providers.Stripe(os.Getenv("STRIPE_WEBHOOK_SECRET")))
//
// Each function returns a plain [hookeep.SourceConfig] that you can change. Give
// sources their own Name if you have two accounts with one provider.
//
// They follow the providers' documentation, so test with a real webhook first.
package providers

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/muhadev/hookeep"
	"github.com/muhadev/hookeep/internal/reason"
	"github.com/muhadev/hookeep/internal/testsign"
)

// Stripe receives Stripe webhooks. The secret is the endpoint's signing secret.
func Stripe(secret string, others ...string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "stripe",
		Verifier: hookeep.TimestampedHMAC{
			Header:    "Stripe-Signature",
			Algorithm: hookeep.SHA256,
			Secrets:   hookeep.NewSecrets(secret, others...),
		},
		Type: hookeep.FromJSON("type"),
		Key:  hookeep.FromJSON("id"),
	}
}

// Paystack receives Paystack webhooks that carry the Paystack-Signature header. The
// secret is the signing secret from the dashboard.
//
// Paystack documents no event ID. The key is the event type and data.id for events
// that happen once per object, and otherwise a hash of the body.
func Paystack(signingSecret string, others ...string) hookeep.SourceConfig {
	return paystack(hookeep.TimestampedHMAC{
		Header:    "Paystack-Signature",
		Algorithm: hookeep.SHA512,
		Secrets:   hookeep.NewSecrets(signingSecret, others...),
	})
}

// PaystackDeprecated receives Paystack webhooks that carry only the older
// X-Paystack-Signature header, which has no timestamp. The secret is the account's
// API secret key.
func PaystackDeprecated(secretKey string, others ...string) hookeep.SourceConfig {
	return paystack(hookeep.HMAC{
		Header:    "X-Paystack-Signature",
		Algorithm: hookeep.SHA512,
		Encoding:  hookeep.Hex,
		Secrets:   hookeep.NewSecrets(secretKey, others...),
	})
}

func paystack(verifier hookeep.Verifier) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name:     "paystack",
		Verifier: verifier,
		Type:     hookeep.FromJSON("event"),
		Key: hookeep.ExtractorFunc(func(r hookeep.Request) (string, error) {
			event, err := hookeep.FromJSON("event").Extract(r)
			if err != nil {
				return "", err
			}
			// Only list events that happen once per object, or real ones will be dropped.
			switch event {
			case "charge.success", "transfer.success", "transfer.reversed", "charge.dispute.create", "charge.dispute.resolve":
				return hookeep.Join(hookeep.FromJSON("event"), hookeep.FromJSON("data", "id")).Extract(r)
			}
			return hookeep.BodyHash().Extract(r)
		}),
	}
}

// Flutterwave receives webhooks from Flutterwave's v4 API. The secret is the secret
// hash from the dashboard.
//
// The signature has no timestamp. Look the transaction up through Flutterwave's API
// before giving value.
func Flutterwave(secretHash string, others ...string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "flutterwave",
		Verifier: hookeep.HMAC{
			Header:    "flutterwave-signature",
			Algorithm: hookeep.SHA256,
			Encoding:  hookeep.Base64,
			Secrets:   hookeep.NewSecrets(secretHash, others...),
		},
		Type: hookeep.FromJSON("type"),
		// The docs use both names.
		Key: firstOf(hookeep.FromJSON("webhook_id"), hookeep.FromJSON("id")),
	}
}

// FlutterwaveV3 receives webhooks from Flutterwave's v3 API. The secret is the
// secret hash from the dashboard.
//
// The header holds the secret itself, so nothing shows that the body is unchanged.
// Always look the transaction up through Flutterwave's API before giving value.
//
// Notices without an event type, such as refunds, get [FlutterwaveOther].
func FlutterwaveV3(secretHash string, others ...string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "flutterwave",
		Verifier: hookeep.SharedSecret{
			Header:  "verif-hash",
			Secrets: hookeep.NewSecrets(secretHash, others...),
		},
		Type: firstOf(hookeep.FromJSON("event"), hookeep.ExtractorFunc(func(r hookeep.Request) (string, error) {
			var body map[string]json.RawMessage
			if err := json.Unmarshal(r.Body, &body); err != nil || len(body) == 0 || body["event"] != nil {
				return "", errors.New("no event type")
			}
			return FlutterwaveOther, nil
		})),
		// There is no event ID, and some events have no data.id. The status keeps a
		// failed charge separate from a later success.
		Key: firstOf(
			hookeep.Join(
				hookeep.FromJSON("event"),
				hookeep.FromJSON("data", "id"),
				hookeep.FromJSON("data", "status"),
			),
			hookeep.BodyHash(),
		),
	}
}

// FlutterwaveOther is the type that [FlutterwaveV3] gives to notices that have none.
const FlutterwaveOther = "hookeep.other"

// MpesaExpress receives the callback from M-Pesa Express (STK push). The event type
// is [MpesaExpressResult] whether or not the customer paid: ResultCode 0 means
// paid.
//
// Safaricom doesn't sign its callbacks, so anyone who learns your URL can send a
// false one. End the callback URL with a secret, as in
// https://example.com/webhooks/mobile/SECRET, and mount the source at
// "/webhooks/mobile/". See [hookeep.URLSecret].
//
// Confirm every result with the M-Pesa Express Query API before giving value, and
// query payments that never got a callback. C2B callbacks aren't supported.
func MpesaExpress(urlSecret string, others ...string) hookeep.SourceConfig {
	id := hookeep.FromJSON("Body", "stkCallback", "CheckoutRequestID")
	return hookeep.SourceConfig{
		Name:     "mpesa",
		Verifier: hookeep.URLSecret{Secrets: hookeep.NewSecrets(urlSecret, others...)},
		Type: hookeep.ExtractorFunc(func(r hookeep.Request) (string, error) {
			if _, err := id.Extract(r); err != nil {
				return "", err
			}
			return MpesaExpressResult, nil
		}),
		// The code stops a false or early callback from hiding the real result.
		Key: hookeep.Join(id, hookeep.FromJSON("Body", "stkCallback", "ResultCode")),
	}
}

// MpesaExpressResult is the event type of every [MpesaExpress] callback.
const MpesaExpressResult = "stkCallback"

// GitHub receives GitHub webhooks. Set the webhook's content type to
// application/json. The event type is GitHub's event name, such as "push".
//
// GitHub doesn't sign the headers that hold the type and key, so don't rely on them
// for anything sensitive. It doesn't resend failed webhooks by itself either.
func GitHub(secret string, others ...string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name:         "github",
		MaxBodyBytes: 25 << 20,
		Verifier:     hubSignature(hookeep.NewSecrets(secret, others...)),
		Type: hookeep.ExtractorFunc(func(r hookeep.Request) (string, error) {
			// The default for webhooks made through the API, which handlers would misread.
			if bytes.HasPrefix(r.Body, []byte("payload=")) {
				return "", reason.Fixed("body is a web form: set the webhook's content type to application/json")
			}
			return hookeep.FromHeader("X-GitHub-Event").Extract(r)
		}),
		Key: hookeep.FromHeader("X-GitHub-Delivery"),
	}
}

// Shopify receives Shopify webhooks. The secret is the app's client secret. The
// event type is the topic, such as "orders/create".
//
// The shop is in event.Header.Get("X-Shopify-Shop-Domain"). Shopify doesn't sign
// the headers that hold the shop, type and key.
func Shopify(clientSecret string, others ...string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "shopify",
		Verifier: hookeep.HMAC{
			Header:    "X-Shopify-Hmac-Sha256",
			Algorithm: hookeep.SHA256,
			Encoding:  hookeep.Base64,
			Secrets:   hookeep.NewSecrets(clientSecret, others...),
		},
		Type:        hookeep.FromHeader("X-Shopify-Topic"),
		KeepHeaders: []string{"X-Shopify-Shop-Domain"},
		// X-Shopify-Event-Id is shared by separate deliveries, so it isn't a key.
		Key: hookeep.FromHeader("X-Shopify-Webhook-Id"),
	}
}

// Slack receives events from Slack's Events API, and answers its URL check. The
// secret is the app's signing secret. The event type is the inner one, such as
// "app_mention". Slash commands and interactive messages aren't supported.
func Slack(signingSecret string, others ...string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "slack",
		Verifier: hookeep.HMAC{
			Header:    "X-Slack-Signature",
			Prefix:    "v0=",
			Algorithm: hookeep.SHA256,
			Encoding:  hookeep.Hex,
			Secrets:   hookeep.NewSecrets(signingSecret, others...),
			Timestamp: hookeep.Timestamp{Header: "X-Slack-Request-Timestamp", Format: "v0:{timestamp}:"},
		},
		// Messages such as app_rate_limited have no inner type or ID.
		Type: firstOf(hookeep.FromJSON("event", "type"), hookeep.FromJSON("type")),
		Key:  firstOf(hookeep.FromJSON("event_id"), hookeep.BodyHash()),
		Setup: hookeep.Setup{Post: func(_ context.Context, r hookeep.Request) (hookeep.Reply, bool, error) {
			var body struct{ Type, Challenge string }
			if json.Unmarshal(r.Body, &body) != nil || body.Type != "url_verification" {
				return hookeep.Reply{}, false, nil
			}
			return hookeep.Reply{Body: []byte(body.Challenge)}, true, nil
		}},
	}
}

// Zoom receives Zoom webhooks, and answers its URL check. The secret is the app's
// secret token. The key is a hash of the body.
//
// Timestamps over 5 minutes old are rejected. Zoom doesn't say whether it signs
// resent events again, so fetch what you missed after an outage from its API.
func Zoom(secretToken string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "zoom",
		Verifier: hookeep.HMAC{
			Header:    "x-zm-signature",
			Prefix:    "v0=",
			Algorithm: hookeep.SHA256,
			Encoding:  hookeep.Hex,
			Secrets:   hookeep.NewSecrets(secretToken),
			Timestamp: hookeep.Timestamp{Header: "x-zm-request-timestamp", Format: "v0:{timestamp}:"},
		},
		Type: hookeep.FromJSON("event"),
		Key:  hookeep.BodyHash(),
		// The reply uses the secret, so only verified requests may get it.
		Setup: hookeep.Setup{Post: func(_ context.Context, r hookeep.Request) (hookeep.Reply, bool, error) {
			var body struct {
				Event   string
				Payload struct{ PlainToken string }
			}
			if json.Unmarshal(r.Body, &body) != nil || body.Event != "endpoint.url_validation" {
				return hookeep.Reply{}, false, nil
			}
			if body.Payload.PlainToken == "" {
				return hookeep.Reply{}, false, errors.New("no plainToken")
			}
			mac := hmac.New(sha256.New, []byte(secretToken))
			mac.Write([]byte(body.Payload.PlainToken))
			reply, err := json.Marshal(map[string]string{
				"plainToken":     body.Payload.PlainToken,
				"encryptedToken": hex.EncodeToString(mac.Sum(nil)),
			})
			return hookeep.Reply{ContentType: "application/json", Body: reply}, true, err
		}},
	}
}

// Meta receives webhooks from WhatsApp, Messenger, Instagram and other Meta
// products, and answers their URL check. The verify token is text you choose and
// enter in Meta's dashboard. The event type is the body's "object".
//
// The key is a hash of the body, which can carry several updates. Go through every
// entry, and use each update's own ID to avoid repeating work.
func Meta(appSecret, verifyToken string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name:         "meta",
		MaxBodyBytes: 3 << 20, // WhatsApp's documented limit is 3 MB.
		Verifier: metaVerifier{
			HMAC:        hubSignature(hookeep.NewSecrets(appSecret)),
			verifyToken: hookeep.NewSecrets(verifyToken),
		},
		Type: hookeep.FromJSON("object"),
		Key:  hookeep.BodyHash(),
		Setup: hookeep.Setup{Get: func(_ context.Context, r hookeep.Request) (hookeep.Reply, error) {
			query := r.URL.Query()
			got := sha256.Sum256([]byte(query.Get("hub.verify_token")))
			want := sha256.Sum256([]byte(verifyToken))
			if verifyToken == "" || !hmac.Equal(got[:], want[:]) || query.Get("hub.mode") != "subscribe" {
				return hookeep.Reply{}, errors.New("wrong verify token or mode")
			}
			return hookeep.Reply{Body: []byte(query.Get("hub.challenge"))}, nil
		}},
	}
}

// hubSignature verifies the header that both GitHub and Meta use.
func hubSignature(secrets hookeep.Secrets) hookeep.HMAC {
	return hookeep.HMAC{
		Header:    "X-Hub-Signature-256",
		Prefix:    "sha256=",
		Algorithm: hookeep.SHA256,
		Encoding:  hookeep.Hex,
		Secrets:   secrets,
	}
}

// metaVerifier also checks at startup that the verify token is set.
type metaVerifier struct {
	hookeep.HMAC
	verifyToken hookeep.Secrets
}

func (v metaVerifier) Validate() error {
	if err := v.HMAC.Validate(); err != nil {
		return fmt.Errorf("app secret: %w", err)
	}
	if err := v.verifyToken.Validate(); err != nil {
		return fmt.Errorf("verify token: %w", err)
	}
	return nil
}

// SignTest implements [testsign.Signer].
func (v metaVerifier) SignTest(r *testsign.Request) error { return testsign.Core(v.HMAC, r) }

// Discord receives Discord's webhook events, and answers its URL check. The public
// key is on the app's General Information page. The event type is the inner one,
// such as "ENTITLEMENT_CREATE", and the key is a hash of the body. Interactions
// aren't supported.
func Discord(publicKey string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "discord",
		Verifier: hookeep.Ed25519{
			Header:     "X-Signature-Ed25519",
			PublicKeys: []string{publicKey},
			Timestamp:  hookeep.Timestamp{Header: "X-Signature-Timestamp", Format: "{timestamp}"},
		},
		Type: hookeep.FromJSON("event", "type"),
		Key:  hookeep.BodyHash(),
		Setup: hookeep.Setup{Post: func(_ context.Context, r hookeep.Request) (hookeep.Reply, bool, error) {
			var body struct{ Type *int }
			ping := json.Unmarshal(r.Body, &body) == nil && body.Type != nil && *body.Type == 0
			return hookeep.Reply{}, ping, nil
		}},
	}
}

// StandardWebhooks receives webhooks from any provider that follows
// https://www.standardwebhooks.com. Name the source after the provider.
func StandardWebhooks(name, secret string, others ...string) hookeep.SourceConfig {
	return standard(name, "webhook-", hookeep.NewSecrets(secret, others...))
}

// Svix receives webhooks from providers that use Svix, such as Clerk and Resend.
// Name the source after the provider.
func Svix(name, secret string, others ...string) hookeep.SourceConfig {
	return standard(name, "svix-", hookeep.NewSecrets(secret, others...))
}

func standard(name, prefix string, secrets hookeep.Secrets) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name:     name,
		Verifier: hookeep.StandardWebhooks{Secrets: secrets, HeaderPrefix: prefix},
		Type:     hookeep.FromJSON("type"),
		Key:      hookeep.FromHeader(prefix + "id"),
	}
}

func firstOf(extractors ...hookeep.Extractor) hookeep.Extractor {
	return hookeep.ExtractorFunc(func(r hookeep.Request) (value string, err error) {
		for _, e := range extractors {
			if value, err = e.Extract(r); err == nil {
				return value, nil
			}
		}
		return "", err
	})
}
