package hookeep

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"strings"
)

// SharedSecret verifies a header that holds the secret itself. It is weaker than a
// signature: it doesn't show that the body is unchanged, and anyone who sees one
// request can forge others.
type SharedSecret struct {
	Header  string
	Secrets Secrets
}

// Verify implements [Verifier].
func (v SharedSecret) Verify(ctx context.Context, r Request) error {
	if err := v.Validate(); err != nil {
		return err
	}
	value, err := r.header(v.Header)
	if err != nil {
		return err
	}
	return matchSecret(v.Secrets, value)
}

func matchSecret(secrets Secrets, value string) error {
	// Hash first, so that timing doesn't reveal the secret's length.
	got := sha256.Sum256([]byte(value))
	matched := false
	for _, secret := range secrets.values() {
		want := sha256.Sum256([]byte(secret))
		if hmac.Equal(got[:], want[:]) {
			matched = true
		}
	}
	if !matched {
		return failure("secret doesn't match")
	}
	return nil
}

// Validate implements [Validator].
func (v SharedSecret) Validate() error {
	if v.Header == "" {
		return failure("no header name")
	}
	return v.Secrets.Validate()
}

// URLSecret verifies that the URL's path ends in a secret, as in
// https://example.com/webhooks/acme/SECRET, for providers that sign nothing. Mount
// the source at a pattern that ends in a slash.
//
// This is the weakest check. It doesn't show that the body is unchanged, and URLs
// often end up in logs, so confirm events through the provider's API.
type URLSecret struct {
	// Secrets need at least 32 letters, digits, "-" or "_". Generate one with:
	// openssl rand -hex 32
	Secrets Secrets
}

const minURLSecret = 32

// Verify implements [Verifier].
func (v URLSecret) Verify(ctx context.Context, r Request) error {
	if err := v.Validate(); err != nil {
		return err
	}
	if r.URL == nil {
		return failure("no URL")
	}
	return matchSecret(v.Secrets, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
}

// Validate implements [Validator].
func (v URLSecret) Validate() error {
	if err := v.Secrets.Validate(); err != nil {
		return err
	}
	for _, secret := range v.Secrets.values() {
		if len(secret) < minURLSecret {
			return failure("a URL secret is shorter than 32 characters")
		}
		for _, c := range secret {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return failure("a URL secret has characters other than letters, digits, - and _")
			}
		}
	}
	return nil
}

func (v SharedSecret) secretHeaders() []string { return []string{v.Header} }
