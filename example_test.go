package hookeep_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"expvar"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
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

// signedAddress verifies a signature of the webhook's full address and the body.
func signedAddress(address, secret string) hookeep.Verifier {
	secrets := hookeep.NewSecrets(secret)
	verify := func(_ context.Context, r hookeep.Request) error {
		if err := secrets.Validate(); err != nil {
			return err
		}
		got, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Acme-Signature"))
		if err != nil {
			return errors.New("signature is not valid base64")
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(address))
		mac.Write(r.Body)
		if !hmac.Equal(got, mac.Sum(nil)) {
			return errors.New("signature doesn't match")
		}
		return nil
	}
	return acmeVerifier{verify, secrets}
}

type acmeVerifier struct {
	hookeep.VerifierFunc
	secrets hookeep.Secrets
}

// Validate stops the app at startup if the secret is missing.
func (v acmeVerifier) Validate() error { return v.secrets.Validate() }

// Write a function for providers that sign in another way.
func ExampleVerifierFunc() {
	verifier := signedAddress("https://example.com/webhooks/acme", os.Getenv("ACME_WEBHOOK_SECRET"))
	_ = verifier
}

// The signature comes from the openssl command.
func TestSignedAddress(t *testing.T) {
	keeper, err := hookeep.New(hookeep.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keeper.Source(hookeep.SourceConfig{
		Name: "acme", Verifier: signedAddress("", ""), Type: hookeep.FromJSON("type"), Key: hookeep.FromJSON("id"),
	}); err == nil {
		t.Error("a missing secret didn't stop the app at startup")
	}

	const address = "https://example.com/webhooks/acme"
	r := hookeep.Request{Header: http.Header{}, Body: []byte(`{"id":1}`)}
	r.Header.Set("X-Acme-Signature", "8tB7WqP3QijqBWwYdIfDyGEX+/rQH4mH+bzbD5+zbcM=")
	if err := signedAddress(address, "secret").Verify(t.Context(), r); err != nil {
		t.Errorf("valid request: %v", err)
	}
	for name, v := range map[string]hookeep.Verifier{
		"other address": signedAddress(address+"2", "secret"),
		"wrong secret":  signedAddress(address, "other"),
		"no secret":     signedAddress(address, ""),
	} {
		if v.Verify(t.Context(), r) == nil {
			t.Errorf("accepted a request with: %s", name)
		}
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

// Count webhooks by outcome. Any metrics library works in the same way.
func ExampleConfig_observe() {
	webhooks := expvar.NewMap("webhooks")
	keeper, err := hookeep.New(hookeep.Config{
		Observe: func(_ context.Context, r hookeep.Result) {
			webhooks.Add(r.Source+"."+string(r.Outcome), 1)
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	_ = keeper
}

// Answer a provider that checks your URL with a GET request.
func ExampleSetup() {
	setup := hookeep.Setup{
		Get: func(_ context.Context, r hookeep.Request) (hookeep.Reply, error) {
			query := r.URL.Query()
			token := os.Getenv("ACME_VERIFY_TOKEN")
			if token == "" || !hmac.Equal([]byte(query.Get("token")), []byte(token)) {
				return hookeep.Reply{}, errors.New("wrong token")
			}
			return hookeep.Reply{Body: []byte(query.Get("challenge"))}, nil
		},
	}
	_ = setup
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
