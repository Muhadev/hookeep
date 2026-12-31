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
	"github.com/muhadev/hookeep/providers"
)

func main() {
	keeper, err := hookeep.New(hookeep.Config{})
	if err != nil {
		log.Fatal(err)
	}

	// Use the current signature if there is a signing secret, and otherwise the
	// deprecated one. Never accept both, because an attacker could then choose
	// the weaker one.
	config := providers.Paystack(os.Getenv("PAYSTACK_SIGNING_SECRET"))
	if os.Getenv("PAYSTACK_SIGNING_SECRET") == "" {
		config = providers.PaystackDeprecated(os.Getenv("PAYSTACK_SECRET_KEY"))
	}
	paystack, err := keeper.Source(config)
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
