package hookeep_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/muhadev/hookeep"
)

// GitHub signs the body, and puts the event type in a header.
func ExampleHMAC() {
	config := hookeep.SourceConfig{
		Name: "github",
		Verifier: hookeep.HMAC{
			Header:    "X-Hub-Signature-256",
			Prefix:    "sha256=",
			Algorithm: hookeep.SHA256,
			Encoding:  hookeep.Hex,
			Secrets:   hookeep.NewSecrets(os.Getenv("GITHUB_WEBHOOK_SECRET")),
		},
		Type: hookeep.FromHeader("X-GitHub-Event"),
		Key:  hookeep.FromHeader("X-GitHub-Delivery"),
	}
	_ = config
}

// While a secret is being replaced, accept both the new and the old one.
func ExampleNewSecrets() {
	secrets := []string{os.Getenv("STRIPE_WEBHOOK_SECRET")}
	if old := os.Getenv("STRIPE_WEBHOOK_SECRET_OLD"); old != "" {
		secrets = append(secrets, old)
	}
	verifier := hookeep.TimestampedHMAC{
		Header:    "Stripe-Signature",
		Algorithm: hookeep.SHA256,
		Secrets:   hookeep.NewSecrets(secrets[0], secrets[1:]...),
	}
	_ = verifier
}

// Combine fields when events have no unique ID of their own.
func ExampleJoin() {
	key := hookeep.Join(
		hookeep.FromJSON("event"),
		hookeep.FromJSON("data", "id"),
	)
	_ = key
}

// standardWebhooks verifies the scheme described at standardwebhooks.com.
func standardWebhooks(secret string) (hookeep.Verifier, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil || len(key) == 0 {
		return nil, errors.New("webhook secret is missing or not valid")
	}
	return hookeep.VerifierFunc(func(_ context.Context, r hookeep.Request) error {
		id, timestamp := r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp")
		seconds, err := strconv.ParseInt(timestamp, 10, 64)
		if err != nil || time.Since(time.Unix(seconds, 0)).Abs() > 5*time.Minute {
			return errors.New("bad timestamp")
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(id + "." + timestamp + "."))
		mac.Write(r.Body)
		want := mac.Sum(nil)
		for signature := range strings.FieldsSeq(r.Header.Get("webhook-signature")) {
			encoded, ok := strings.CutPrefix(signature, "v1,")
			if !ok {
				continue
			}
			got, err := base64.StdEncoding.DecodeString(encoded)
			if err == nil && hmac.Equal(got, want) {
				return nil
			}
		}
		return errors.New("no matching signature")
	}), nil
}

// Write a function for providers that sign in another way.
func ExampleVerifierFunc() {
	verifier, err := standardWebhooks(os.Getenv("WEBHOOK_SECRET"))
	if err != nil {
		log.Fatal(err)
	}
	_ = verifier
}

// The values are a widely published example from Standard Webhooks libraries.
func TestStandardWebhooksExample(t *testing.T) {
	const secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	request := func(change func(http.Header)) hookeep.Request {
		h := http.Header{}
		h.Set("webhook-id", "msg_p5jXN8AQM9LWM0D4loKWxJek")
		h.Set("webhook-timestamp", "1614265330")
		h.Set("webhook-signature", "v1a,ignored v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=")
		change(h)
		return hookeep.Request{Header: h, Body: []byte(`{"test": 2432232314}`)}
	}
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Unix(1614265330, 0)))
		verifier, err := standardWebhooks(secret)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifier.Verify(t.Context(), request(func(http.Header) {})); err != nil {
			t.Errorf("valid request: %v", err)
		}
		for name, change := range map[string]func(http.Header){
			"other ID":     func(h http.Header) { h.Set("webhook-id", "msg_other") },
			"other time":   func(h http.Header) { h.Set("webhook-timestamp", "1614265331") },
			"no signature": func(h http.Header) { h.Del("webhook-signature") },
		} {
			if verifier.Verify(t.Context(), request(change)) == nil {
				t.Errorf("accepted a request with: %s", name)
			}
		}
		time.Sleep(5*time.Minute + time.Second)
		if verifier.Verify(t.Context(), request(func(http.Header) {})) == nil {
			t.Error("accepted an old request")
		}
	})
	if _, err := standardWebhooks(""); err == nil {
		t.Error("accepted an empty secret")
	}
}

// serve finishes running handlers before the app stops.
func serve(server *http.Server) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	failed := make(chan error, 1)
	go func() { failed <- server.ListenAndServe() }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}

	timeout, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return server.Shutdown(timeout)
}

// Stop the server gently, so that running handlers can finish.
func ExampleSource_shutdown() {
	mux := http.NewServeMux() // Mount your sources here.
	if err := serve(&http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
	}); err != nil {
		log.Fatal(err)
	}
}

// Every Go snippet in the guides must appear in this file, which is compiled
// and tested. Indentation may differ.
func TestGuidesMatchExamples(t *testing.T) {
	trim := func(s string) string {
		var lines []string
		for line := range strings.Lines(s) {
			lines = append(lines, strings.TrimSpace(line))
		}
		return strings.Join(lines, "\n")
	}
	this, err := os.ReadFile("example_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"docs/adding-a-provider.md", "docs/production.md"} {
		guide, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		blocks := strings.Split(string(guide), "```go\n")[1:]
		if len(blocks) == 0 {
			t.Errorf("%s has no Go snippets", name)
		}
		for _, block := range blocks {
			snippet, _, _ := strings.Cut(block, "\n```")
			if !strings.Contains(trim(string(this)), trim(snippet)) {
				t.Errorf("%s has a snippet that isn't in example_test.go:\n%s", name, snippet)
			}
		}
	}
}
