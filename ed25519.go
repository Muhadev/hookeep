package hookeep

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
)

// Ed25519 verifies a header that holds a hex Ed25519 signature.
type Ed25519 struct {
	Header string

	// PublicKeys are in hex. A request may match any of them.
	PublicKeys []string

	Timestamp Timestamp
}

// Verify implements [Verifier].
func (v Ed25519) Verify(ctx context.Context, r Request) error {
	if err := v.Validate(); err != nil {
		return err
	}
	value, err := r.header(v.Header)
	if err != nil {
		return err
	}
	signature, err := hex.DecodeString(value)
	if err != nil {
		return failure("signature is not encoded as expected")
	}
	before, err := v.Timestamp.signedText(r)
	if err != nil {
		return err
	}
	message := append([]byte(before), r.Body...)
	for _, text := range v.PublicKeys {
		key, err := hex.DecodeString(text)
		if err == nil && ed25519.Verify(key, message, signature) {
			return nil
		}
	}
	return failure("signature doesn't match")
}

// Validate implements [Validator].
func (v Ed25519) Validate() error {
	if v.Header == "" {
		return failure("no header name")
	}
	if len(v.PublicKeys) == 0 {
		return failure("no public keys")
	}
	for _, text := range v.PublicKeys {
		if key, err := hex.DecodeString(text); err != nil || len(key) != ed25519.PublicKeySize {
			return failure("a public key is not 32 bytes of hex")
		}
	}
	return v.Timestamp.validate()
}

func (v Ed25519) secretHeaders() []string { return []string{v.Header} }
