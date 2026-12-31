// Package providers has ready-made configurations for common webhook providers.
//
//	source, err := keeper.Source(providers.Stripe(os.Getenv("STRIPE_WEBHOOK_SECRET")))
//
// Pass more than one secret while you replace one. A missing secret is reported
// by [hookeep.Keeper.Source].
//
// Each function returns a plain [hookeep.SourceConfig], so you can change any
// part of it. If you have two accounts with one provider, give each source its
// own Name.
//
// They follow the providers' documentation. Test with a real webhook before you
// rely on one, and tell us if something differs.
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

// Stripe receives Stripe webhooks. The secret is the endpoint's signing secret,
// which starts with "whsec_".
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

// Paystack receives Paystack webhooks that carry the Paystack-Signature header.
// The secret is the signing secret from the dashboard, which starts with
// "whsec_".
//
// Paystack documents no event ID. For events that happen once for each object,
// such as charge.success and transfer.success, the key is the event type with
// data.id. For all others, such as refunds and subscriptions, it is a hash of
// the body.
func Paystack(signingSecret string, others ...string) hookeep.SourceConfig {
	return paystack(hookeep.TimestampedHMAC{
		Header:    "Paystack-Signature",
		Algorithm: hookeep.SHA512,
		Secrets:   hookeep.NewSecrets(signingSecret, others...),
	})
}

// PaystackDeprecated receives Paystack webhooks that carry only the older
// X-Paystack-Signature header. The secret is the account's API secret key.
//
// This signature has no timestamp. To move to [Paystack], create a signing
// secret in the dashboard, wait until webhooks carry the new header, then
// switch. See Paystack for how the key is chosen.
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
			// Only list events that can't happen twice for one object. Wrongly
			// listing one would make apps drop real events.
			switch event {
			case "charge.success", "transfer.success", "transfer.reversed", "charge.dispute.create", "charge.dispute.resolve":
				return hookeep.Join(hookeep.FromJSON("event"), hookeep.FromJSON("data", "id")).Extract(r)
			}
			// Refunds and subscriptions have no data.id, reminders repeat for
			// one dispute, and some events have a list as their data.
			return hookeep.BodyHash().Extract(r)
		}),
	}
}

// Flutterwave receives webhooks from Flutterwave's v4 API. The secret is the
// secret hash from the dashboard.
//
// The signature has no timestamp. Before giving value, look the transaction up
// through Flutterwave's API and check its status, amount and currency.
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
		// Flutterwave's docs call the ID "webhook_id" in some places and "id"
		// in others.
		Key: firstOf(hookeep.FromJSON("webhook_id"), hookeep.FromJSON("id")),
	}
}

// FlutterwaveV3 receives webhooks from Flutterwave's v3 API. The secret is the
// secret hash from the dashboard.
//
// It is weaker than [Flutterwave], because the header holds the secret hash
// itself and doesn't show that the body is unchanged. Always look the
// transaction up through Flutterwave's API before giving value.
//
// Flutterwave sends some notices, such as refunds and virtual card debits,
// without an event type. Theirs is [FlutterwaveOther].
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
		// There is no event ID. The status keeps a failed charge separate from
		// a later success. Some events, such as subscription.cancelled, have
		// no data.id.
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

// FlutterwaveOther is the event type that [FlutterwaveV3] gives to notices that
// don't have one. Look at the payload to see what happened.
const FlutterwaveOther = "hookeep.other"

// MpesaExpress receives the callback from M-Pesa Express, also called STK push,
// in Safaricom's Daraja API. The event type is [MpesaExpressResult] whether or
// not the customer paid: check ResultCode, where 0 means paid.
//
// SAFARICOM DOESN'T SIGN ITS CALLBACKS, so anyone who learns your URL can
// send a false one. You choose the URL for each payment, so put a secret at the
// end, as in https://example.com/webhooks/mobile/SECRET, and mount the source at
// "/webhooks/mobile/". The secret must have at least 32 letters and digits. See
// [hookeep.URLSecret] for how to keep it safe.
//
// Even then, treat the callback only as a hint. Check that you started the
// payment, by its CheckoutRequestID, and confirm the result with the M-Pesa
// Express Query API before giving value. Safaricom may not resend a callback
// that you failed to receive, so also query payments that never got one.
//
// It isn't for C2B confirmation and validation, which expect a reply.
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
		// The code is included so that a false callback, or an early failure,
		// can't hide the real result.
		Key: hookeep.Join(id, hookeep.FromJSON("Body", "stkCallback", "ResultCode")),
	}
}

// MpesaExpressResult is the event type that [MpesaExpress] gives to every
// callback, because Safaricom doesn't send one.
const MpesaExpressResult = "stkCallback"

// GitHub receives GitHub webhooks. Set the webhook's content type to
// application/json: the other choice, a web form, is rejected. The event type is
// GitHub's event name, such as "push".
//
// The type and key come from headers that GitHub doesn't sign, so someone who
// captured a request could change them. Make handlers safe to repeat, and don't
// rely on the type alone for anything sensitive.
//
// GITHUB DOESN'T RESEND FAILED WEBHOOKS by itself. You have 3 days to resend
// them by hand or through its API. Webhooks of up to 25 MB, GitHub's own limit,
// are accepted.
func GitHub(secret string, others ...string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name:         "github",
		MaxBodyBytes: 25 << 20,
		Verifier: hookeep.HMAC{
			Header:    "X-Hub-Signature-256",
			Prefix:    "sha256=",
			Algorithm: hookeep.SHA256,
			Encoding:  hookeep.Hex,
			Secrets:   hookeep.NewSecrets(secret, others...),
		},
		Type: hookeep.ExtractorFunc(func(r hookeep.Request) (string, error) {
			// Webhooks made through GitHub's API are forms unless you ask for
			// JSON. Handlers expect JSON, and might drop the event.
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
// The type and key come from headers that the signature doesn't cover. See
// [GitHub] for what that means.
//
// The shop that sent the event is in Event.Header, as
// event.Header.Get("X-Shopify-Shop-Domain"). Save it with the event if your app
// serves several shops. It isn't signed either, so check that you know the shop.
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
// "app_mention".
//
// It isn't for slash commands or interactive messages, which use another format
// and expect a reply.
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
		// Messages about the app itself, such as app_rate_limited, have only an
		// outer type.
		Type: firstOf(hookeep.FromJSON("event", "type"), hookeep.FromJSON("type")),
		// Those messages have no ID either, but contain the time.
		Key: firstOf(hookeep.FromJSON("event_id"), hookeep.BodyHash()),
		Setup: hookeep.Setup{Post: func(_ context.Context, r hookeep.Request) (hookeep.Reply, bool, error) {
			var body struct{ Type, Challenge string }
			if json.Unmarshal(r.Body, &body) != nil || body.Type != "url_verification" {
				return hookeep.Reply{}, false, nil
			}
			return hookeep.Reply{Body: []byte(body.Challenge)}, true, nil
		}},
	}
}

// Zoom receives Zoom webhooks, and answers its URL check. The secret is the
// app's secret token.
//
// Timestamps more than 5 minutes old are rejected, as in Zoom's own code. Zoom
// resends failed events for over an hour, and doesn't say whether it signs them
// again. If it doesn't, those are rejected too, so after your app has been down,
// fetch what you missed from Zoom's API.
//
// Zoom documents no event ID, so the key is a hash of the body, which contains
// the time of the event.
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
		// The reply is made with the secret, so it must only be given to
		// verified requests.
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
// products, and answers their URL check. The verify token is text you choose
// and enter in Meta's dashboard. The event type is the body's "object", such as
// "whatsapp_business_account".
//
// One webhook can carry several updates. Meta gives the webhook itself no ID,
// so the key is a hash of the body. In your handler, go through every entry and
// use each update's own ID, such as the message ID, to avoid repeating work.
// The signature has no timestamp.
func Meta(appSecret, verifyToken string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name:         "meta",
		MaxBodyBytes: 3 << 20, // WhatsApp's documented limit is 3 MB.
		Verifier: metaVerifier{
			HMAC: hookeep.HMAC{
				Header:    "X-Hub-Signature-256",
				Prefix:    "sha256=",
				Algorithm: hookeep.SHA256,
				Encoding:  hookeep.Hex,
				Secrets:   hookeep.NewSecrets(appSecret),
			},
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

// metaVerifier also checks at startup that the verify token is set.
type metaVerifier struct {
	hookeep.HMAC
	verifyToken hookeep.Secrets
}

// Validate implements [hookeep.Validator].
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

// Discord receives Discord's webhook events, and answers its URL check. The
// public key is on the app's General Information page. The event type is the
// inner one, such as "ENTITLEMENT_CREATE".
//
// Discord documents no event ID, so the key is a hash of the body, which
// contains the time of the event. It isn't for interactions, such as slash
// commands, which expect a reply.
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
// https://www.standardwebhooks.com with "webhook-" headers. Name the source
// after the provider.
func StandardWebhooks(name, secret string, others ...string) hookeep.SourceConfig {
	return standard(name, "webhook-", hookeep.NewSecrets(secret, others...))
}

// Svix receives webhooks from providers that send them through Svix, with
// "svix-" headers. Clerk and Resend are two of them. Name the source after the
// provider.
func Svix(name, secret string, others ...string) hookeep.SourceConfig {
	return standard(name, "svix-", hookeep.NewSecrets(secret, others...))
}

func standard(name, prefix string, secrets hookeep.Secrets) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name:     name,
		Verifier: hookeep.StandardWebhooks{Secrets: secrets, HeaderPrefix: prefix},
		Type:     hookeep.FromJSON("type"),
		Key:      hookeep.FromHeader(prefix + "id"), // Covered by the signature.
	}
}

// firstOf returns the first value that can be read.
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
