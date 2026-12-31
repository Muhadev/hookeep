// Command paystack receives Paystack webhooks. It expects the current signature
// unless it is run with -deprecated.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/muhadev/hookeep"
	"github.com/muhadev/hookeep/providers"
)

func main() {
	deprecated := flag.Bool("deprecated", false, "expect the older X-Paystack-Signature header")
	flag.Parse()

	keeper, err := hookeep.New(hookeep.Config{})
	if err != nil {
		log.Fatal(err)
	}

	// The weaker signature must be asked for. Falling back to it when a secret
	// is missing would turn a mistake in the settings into a security problem,
	// and accepting both would let an attacker choose the weaker one.
	config := providers.Paystack(os.Getenv("PAYSTACK_SIGNING_SECRET"))
	if *deprecated {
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
