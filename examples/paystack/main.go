// Command paystack receives Paystack webhooks.
package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/muhadev/hookeep"
)

func main() {
	keeper, err := hookeep.New(hookeep.Config{})
	if err != nil {
		log.Fatal(err)
	}
	paystack, err := keeper.Source(paystackConfig(
		os.Getenv("PAYSTACK_SIGNING_SECRET"), os.Getenv("PAYSTACK_SECRET_KEY")))
	if err != nil {
		log.Fatal(err)
	}
	paystack.Handle("charge.success", chargeSucceeded)

	mux := http.NewServeMux()
	mux.Handle("/webhooks/paystack", paystack)
	server := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}

// paystackConfig uses the current signature if there is a signing secret
// (whsec_...), and otherwise the deprecated one, which is keyed with the
// account's API secret key and has no timestamp.
//
// To move to the current signature, create a signing secret in the Paystack
// dashboard, wait until webhooks carry the Paystack-Signature header, then set
// PAYSTACK_SIGNING_SECRET. It never accepts both, because an attacker could
// then choose the weaker one.
func paystackConfig(signingSecret, secretKey string) hookeep.SourceConfig {
	var verifier hookeep.Verifier = hookeep.TimestampedHMAC{
		Header:    "Paystack-Signature",
		Algorithm: hookeep.SHA512,
		Secrets:   hookeep.NewSecrets(signingSecret),
	}
	if signingSecret == "" {
		verifier = hookeep.HMAC{
			Header:    "X-Paystack-Signature",
			Algorithm: hookeep.SHA512,
			Encoding:  hookeep.Hex,
			Secrets:   hookeep.NewSecrets(secretKey),
		}
	}
	return hookeep.SourceConfig{
		Name:     "paystack",
		Verifier: verifier,
		Type:     hookeep.FromJSON("event"),
		// Paystack documents no event ID, so combine the type with the ID of
		// the charge. Check that this suits every other event you handle.
		Key: hookeep.Join(hookeep.FromJSON("event"), hookeep.FromJSON("data", "id")),
	}
}

// chargeSucceeded may run more than once for the same event. In a real app,
// save the event here and process it in a worker.
func chargeSucceeded(ctx context.Context, event hookeep.Event) error {
	var body struct {
		Data struct {
			Reference string `json:"reference"`
		} `json:"data"`
	}
	if err := json.Unmarshal(event.Payload, &body); err != nil {
		return hookeep.Permanent(err)
	}
	log.Printf("charge %s succeeded (key %s)", body.Data.Reference, event.Key)
	return nil
}
