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
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/muhadev/hookeep"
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
// Paystack documents no event ID, so the key combines the event type with
// data.id. Check that this suits every event you handle: an event type that can
// happen twice for the same object needs another field in the key.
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
		Key:      hookeep.Join(hookeep.FromJSON("event"), hookeep.FromJSON("data", "id")),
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
func FlutterwaveV3(secretHash string, others ...string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "flutterwave",
		Verifier: hookeep.SharedSecret{
			Header:  "verif-hash",
			Secrets: hookeep.NewSecrets(secretHash, others...),
		},
		Type: hookeep.FromJSON("event"),
		// There is no event ID. The status keeps a failed charge separate from
		// a later success.
		Key: hookeep.Join(
			hookeep.FromJSON("event"),
			hookeep.FromJSON("data", "id"),
			hookeep.FromJSON("data", "status"),
		),
	}
}

// GitHub receives GitHub webhooks. Set the webhook's content type to
// application/json. The event type is GitHub's event name, such as "push".
//
// The type and key come from headers that GitHub doesn't sign, so someone who
// captured a request could change them. Make handlers safe to repeat, and don't
// rely on the type alone for anything sensitive.
func GitHub(secret string, others ...string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "github",
		Verifier: hookeep.HMAC{
			Header:    "X-Hub-Signature-256",
			Prefix:    "sha256=",
			Algorithm: hookeep.SHA256,
			Encoding:  hookeep.Hex,
			Secrets:   hookeep.NewSecrets(secret, others...),
		},
		Type: hookeep.FromHeader("X-GitHub-Event"),
		Key:  hookeep.FromHeader("X-GitHub-Delivery"),
	}
}

// Shopify receives Shopify webhooks. The secret is the app's client secret. The
// event type is the topic, such as "orders/create".
//
// The type and key come from headers that the signature doesn't cover. See
// [GitHub] for what that means.
func Shopify(clientSecret string, others ...string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "shopify",
		Verifier: hookeep.HMAC{
			Header:    "X-Shopify-Hmac-Sha256",
			Algorithm: hookeep.SHA256,
			Encoding:  hookeep.Base64,
			Secrets:   hookeep.NewSecrets(clientSecret, others...),
		},
		Type: hookeep.FromHeader("X-Shopify-Topic"),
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
		Key:  hookeep.FromJSON("event_id"),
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
// Zoom resends events for about 85 minutes, and doesn't say whether it signs
// them again, so timestamps up to 90 minutes old are accepted. Zoom documents
// no event ID, so the key is a hash of the body, which contains the time of the
// event.
func Zoom(secretToken string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "zoom",
		Verifier: hookeep.HMAC{
			Header:    "x-zm-signature",
			Prefix:    "v0=",
			Algorithm: hookeep.SHA256,
			Encoding:  hookeep.Hex,
			Secrets:   hookeep.NewSecrets(secretToken),
			Timestamp: hookeep.Timestamp{
				Header:    "x-zm-request-timestamp",
				Format:    "v0:{timestamp}:",
				Tolerance: 90 * time.Minute,
			},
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
	secrets := hookeep.NewSecrets(appSecret)
	if verifyToken == "" {
		// Reported as a missing secret when the source is added.
		secrets = hookeep.NewSecrets("")
	}
	return hookeep.SourceConfig{
		Name: "meta",
		Verifier: hookeep.HMAC{
			Header:    "X-Hub-Signature-256",
			Prefix:    "sha256=",
			Algorithm: hookeep.SHA256,
			Encoding:  hookeep.Hex,
			Secrets:   secrets,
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
