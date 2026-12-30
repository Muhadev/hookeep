package hookeep

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"time"
)

// Request is the part of an HTTP request that verifiers and extractors see.
// They must not modify it.
type Request struct {
	// URL is the URL as this app received it. Behind a proxy it can differ
	// from the one the provider called.
	URL *url.URL

	Header http.Header

	// Body is the raw request body. Signatures cover these exact bytes.
	Body []byte
}

// Verifier checks that a request came from the provider. A nil error accepts
// the request. Any error rejects it with a 401 response, and the error's text
// is neither sent nor logged.
//
// Write one for providers that the built-in verifiers don't cover. Compare
// signatures with [crypto/hmac.Equal], never with ==.
type Verifier interface {
	Verify(ctx context.Context, r Request) error
}

// VerifierFunc lets a function act as a [Verifier].
type VerifierFunc func(ctx context.Context, r Request) error

// Verify calls f.
func (f VerifierFunc) Verify(ctx context.Context, r Request) error { return f(ctx, r) }

// Secrets holds one or more secrets for a source. A request is accepted if it
// matches any of them, so a secret can be replaced without downtime. Printing
// or logging Secrets never shows the values.
type Secrets struct {
	values []string
}

// NewSecrets returns the given secrets. Every value must be non-empty:
// [Keeper.Source] rejects an empty one, which usually means that an
// environment variable is not set.
func NewSecrets(current string, others ...string) Secrets {
	return Secrets{values: append([]string{current}, others...)}
}

// String returns a placeholder instead of the secrets.
func (s Secrets) String() string { return "[redacted]" }

// GoString keeps the secrets out of %#v output.
func (s Secrets) GoString() string { return s.String() }

// LogValue keeps the secrets out of structured logs.
func (s Secrets) LogValue() slog.Value { return slog.StringValue(s.String()) }

// Algorithm is the hash used by an HMAC signature. It has no default.
type Algorithm int

// The supported algorithms.
const (
	SHA256 Algorithm = iota + 1
	SHA512
)

// Encoding is how a signature is written in its header. It has no default.
type Encoding int

// The supported encodings.
const (
	Hex Encoding = iota + 1
	Base64
)

// HMAC verifies a header that holds an HMAC of the request body.
//
// The signature has no timestamp, so a captured request stays valid. Only
// duplicate detection, which needs storage, protects against it being sent
// again.
type HMAC struct {
	Header    string
	Prefix    string // Text before the signature, such as "sha256=". Optional.
	Algorithm Algorithm
	Encoding  Encoding
	Secrets   Secrets
}

// Verify implements [Verifier].
func (v HMAC) Verify(ctx context.Context, r Request) error { return ErrNotImplemented }

// TimestampedHMAC verifies a header such as "t=1700000000,v1=5257a8...", where
// the signature is a hex HMAC of the timestamp, a full stop and the body.
// Header entries other than t and v1 are ignored.
type TimestampedHMAC struct {
	Header    string
	Algorithm Algorithm
	Secrets   Secrets

	// Tolerance is how far the timestamp may be from the current time, in
	// either direction. The default is 5 minutes.
	Tolerance time.Duration
}

// Verify implements [Verifier].
func (v TimestampedHMAC) Verify(ctx context.Context, r Request) error { return ErrNotImplemented }

// SharedSecret verifies a header that holds the secret itself.
//
// This is weaker than a signature. It shows that the sender knows the secret,
// but not that the body is unchanged, and anyone who sees one request can
// forge others. Use a signature if the provider offers one, and confirm
// important facts through the provider's API.
type SharedSecret struct {
	Header  string
	Secrets Secrets
}

// Verify implements [Verifier].
func (v SharedSecret) Verify(ctx context.Context, r Request) error { return ErrNotImplemented }
