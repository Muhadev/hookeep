package hookeep

import "context"

// Verifier checks that a request came from the provider. Any error rejects the
// request with a 401, and the error's text isn't logged.
//
// In your own verifier, compare signatures with [crypto/hmac.Equal], and implement
// [Validator] so that a missing secret stops the app at startup.
type Verifier interface {
	Verify(ctx context.Context, r Request) error
}

// VerifierFunc lets a function act as a [Verifier].
type VerifierFunc func(ctx context.Context, r Request) error

// Verify calls f.
func (f VerifierFunc) Verify(ctx context.Context, r Request) error { return f(ctx, r) }

// Validate implements [Validator].
func (f VerifierFunc) Validate() error {
	if f == nil {
		return failure("missing")
	}
	return nil
}
