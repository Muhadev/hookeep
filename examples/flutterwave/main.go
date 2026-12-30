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
)

func main() {
	useV3 := flag.Bool("v3", false, "receive webhooks from the v3 API")
	flag.Parse()

	config := v4Config
	if *useV3 {
		config = v3Config
	}
	keeper, err := hookeep.New(hookeep.Config{})
	if err != nil {
		log.Fatal(err)
	}
	flutterwave, err := keeper.Source(config(os.Getenv("FLUTTERWAVE_SECRET_HASH")))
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

func v4Config(secretHash string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "flutterwave",
		Verifier: hookeep.HMAC{
			Header:    "flutterwave-signature",
			Algorithm: hookeep.SHA256,
			Encoding:  hookeep.Base64,
			Secrets:   hookeep.NewSecrets(secretHash),
		},
		Type: hookeep.FromJSON("type"),
		Key:  hookeep.ExtractorFunc(v4Key),
	}
}

// v4Key reads the webhook ID, which Flutterwave's docs call "webhook_id" in
// some places and "id" in others.
func v4Key(r hookeep.Request) (string, error) {
	if key, err := hookeep.FromJSON("webhook_id").Extract(r); err == nil {
		return key, nil
	}
	return hookeep.FromJSON("id").Extract(r)
}

// v3Config is weaker than v4Config. The header holds the secret hash itself,
// so it doesn't show that the body is unchanged.
func v3Config(secretHash string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "flutterwave",
		Verifier: hookeep.SharedSecret{
			Header:  "verif-hash",
			Secrets: hookeep.NewSecrets(secretHash),
		},
		Type: hookeep.FromJSON("event"),
		// There is no webhook ID. The status keeps a failed charge separate
		// from a later success.
		Key: hookeep.Join(
			hookeep.FromJSON("event"),
			hookeep.FromJSON("data", "id"),
			hookeep.FromJSON("data", "status"),
		),
	}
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
