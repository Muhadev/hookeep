// Package testsign lets hookeeptest sign requests with the secrets inside a
// verifier, without giving apps a way to read or use those secrets.
package testsign

import (
	"crypto/ed25519"
	"net/http"
	"net/url"
	"time"
)

// Request is a test request. Signing it may change any field.
type Request struct {
	URL    *url.URL
	Header http.Header
	Body   []byte

	// Time is when the request is signed.
	Time time.Time

	// PrivateKey finds the key that belongs to a public key in hex, or nil.
	PrivateKey func(publicKey string) ed25519.PrivateKey
}

// Signer is implemented by verifiers outside the core package.
type Signer interface {
	SignTest(r *Request) error
}

// Core signs for the core package's verifiers, which sets it.
var Core func(verifier any, r *Request) error
