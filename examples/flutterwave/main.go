// Command flutterwave receives Flutterwave webhooks. It expects the v4 API
// unless it is run with -v3.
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
	useV3 := flag.Bool("v3", false, "receive webhooks from the v3 API")
	flag.Parse()

	config := providers.Flutterwave(os.Getenv("FLUTTERWAVE_SECRET_HASH"))
	if *useV3 {
		config = providers.FlutterwaveV3(os.Getenv("FLUTTERWAVE_SECRET_HASH"))
	}
	keeper, err := hookeep.New(hookeep.Config{})
	if err != nil {
		log.Fatal(err)
	}
	flutterwave, err := keeper.Source(config)
	if err != nil {
		log.Fatal(err)
	}
	flutterwave.Handle("charge.completed", chargeCompleted)

	mux := http.NewServeMux()
	mux.Handle("/webhooks/flutterwave", flutterwave)
	server := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}

// chargeCompleted may run more than once for the same event. In a real app,
// save the event here and process it in a worker.
//
// The charge may have failed, and neither version signs a timestamp. Before
// giving value, look the charge up through Flutterwave's API and check its
// status, amount, currency and reference.
func chargeCompleted(ctx context.Context, event hookeep.Event) error {
	var body struct {
		Data struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(event.Payload, &body); err != nil {
		return hookeep.Permanent(err)
	}
	log.Printf("charge completed with status %q (key %s)", body.Data.Status, event.Key)
	return nil
}
