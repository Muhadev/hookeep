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

// NewRequest returns a POST request that the source accepts as genuine, signed now
// with the first secret in the configuration. Use made-up secrets, never real ones.
//
// If the type or key comes from a header, as for GitHub and Shopify, set it
// yourself. Custom verifiers aren't supported.
//
// This tests your handlers. To test the configuration, use [Check] with recorded
// webhooks.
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
	// Signing may have changed the URL and body.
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

// Ed25519Key returns a new public key, in hex, for providers such as Discord.
// [NewRequest] can sign for it until the test ends.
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
