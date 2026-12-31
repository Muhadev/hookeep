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

	stripe, err := keeper.Source(providers.Stripe(os.Getenv("STRIPE_WEBHOOK_SECRET")))
	if err != nil {
		log.Fatal(err)
	}
	stripe.Handle("invoice.paid", invoicePaid)

	mux := http.NewServeMux()
	mux.Handle("/webhooks/stripe", stripe)

	server := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}

// invoicePaid may run more than once for the same event.
func invoicePaid(ctx context.Context, event hookeep.Event) error {
	var body struct {
		Data struct {
			Object struct {
				ID string `json:"id"`
			} `json:"object"`
		} `json:"data"`
	}
	if err := json.Unmarshal(event.Payload, &body); err != nil {
		return hookeep.Permanent(err) // Trying again can't fix bad JSON.
	}
	return markInvoicePaid(ctx, body.Data.Object.ID)
}

// markInvoicePaid stands in for your own code. Setting a status is safe to
// repeat. Adding to a balance is not.
func markInvoicePaid(ctx context.Context, invoiceID string) error {
	log.Printf("invoice %s is paid", invoiceID)
	return nil
}
