package hookeeptest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/muhadev/hookeep"
	"github.com/muhadev/hookeep/internal/testsign"
)

// NewRequest returns a POST request that the source accepts as genuine, so you
// can test your handlers without a provider. The target is a path such as
// "/webhooks/stripe". Use made-up secrets, never real ones.
//
// The request is signed at the current time with the first secret in the
// configuration. For [hookeep.URLSecret], the secret is added to the end of the
// target. For OPay, the signature is added to the body.
//
// If the source reads the type or key from a header, as it does for GitHub and
// Shopify, set those headers yourself.
//
// This shows that your handlers work. It doesn't show that the configuration
// matches what the provider really sends: for that, use [Check] with recorded
// webhooks. Custom verifiers aren't supported.
func NewRequest(t testing.TB, config hookeep.SourceConfig, target, body string) *http.Request {
	t.Helper()
	r, err := newRequest(config, target, body)
	if err != nil {
		t.Fatalf("hookeeptest: can't sign for source %q: %v", config.Name, err)
	}
	return r
}

func newRequest(config hookeep.SourceConfig, target, body string) (*http.Request, error) {
	r := httptest.NewRequest(http.MethodPost, target, nil)
	r.Header.Set("Content-Type", "application/json")
	signed := &testsign.Request{
		URL: r.URL, Header: r.Header, Body: []byte(body), Time: time.Now(), PrivateKey: privateKey,
	}
	if err := testsign.Core(config.Verifier, signed); err != nil {
		return nil, err
	}
	// Create it again, so that every part agrees with the signed URL and body.
	r = httptest.NewRequest(http.MethodPost, signed.URL.RequestURI(), bytes.NewReader(signed.Body))
	r.Header = signed.Header
	return r, nil
}

var privateKeys sync.Map // Public key in hex to ed25519.PrivateKey.

func privateKey(publicKey string) ed25519.PrivateKey {
	key, _ := privateKeys.Load(publicKey)
	private, _ := key.(ed25519.PrivateKey)
	return private
}

// Ed25519Key returns a new public key, in hex, for providers such as Discord
// that sign with a private key. [NewRequest] can sign for it until the test
// ends.
func Ed25519Key(t testing.TB) string {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("hookeeptest: %v", err)
	}
	text := hex.EncodeToString(public)
	privateKeys.Store(text, private)
	t.Cleanup(func() { privateKeys.Delete(text) })
	return text
}
