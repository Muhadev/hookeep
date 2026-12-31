package hookeep

import (
	"cmp"
	"context"
	"encoding/base64"
	"strings"
	"time"
)

// StandardWebhooks verifies the symmetric "v1" signatures described at
// https://www.standardwebhooks.com.
type StandardWebhooks struct {
	// Secrets are in base64, with or without "whsec_" at the start.
	Secrets Secrets

	// HeaderPrefix defaults to "webhook-". Svix uses "svix-".
	HeaderPrefix string

	// Tolerance is how old or early a request may be. The default is 5 minutes.
	Tolerance time.Duration
}

// Verify implements [Verifier].
func (v StandardWebhooks) Verify(ctx context.Context, r Request) error {
	keys, err := v.keys()
	if err != nil {
		return err
	}
	prefix := v.headerPrefix()
	id, err := r.header(prefix + "id")
	if err != nil {
		return err
	}
	timestamp, err := r.header(prefix + "timestamp")
	if err != nil {
		return err
	}
	header, err := r.header(prefix + "signature")
	if err != nil {
		return err
	}
	if err := checkTimestamp(timestamp, v.Tolerance); err != nil {
		return err
	}

	if len(header) > maxSignatureHeader {
		return failure("signature header is too long")
	}
	var signatures [][]byte
	for entry := range strings.FieldsSeq(header) {
		encoded, ok := strings.CutPrefix(entry, "v1,")
		if !ok {
			continue
		}
		signature, err := Base64.decode(encoded)
		if err != nil {
			return failure("signature is not encoded as expected")
		}
		signatures = append(signatures, signature)
	}
	switch {
	case len(signatures) == 0:
		return failure("no v1 signature")
	case len(signatures) > maxSignatures:
		return failure("too many signatures")
	}
	if !matchHMAC(SHA256, keys, signatures, []byte(id+"."+timestamp+"."), r.Body) {
		return failure("signature doesn't match")
	}
	return nil
}

// Validate implements [Validator].
func (v StandardWebhooks) Validate() error {
	if v.Tolerance < 0 {
		return failure("tolerance is negative")
	}
	_, err := v.keys()
	return err
}

func (v StandardWebhooks) headerPrefix() string {
	return cmp.Or(v.HeaderPrefix, "webhook-")
}

func (v StandardWebhooks) keys() (Secrets, error) {
	if err := v.Secrets.Validate(); err != nil {
		return Secrets{}, err
	}
	var keys []string
	for _, secret := range v.Secrets.values() {
		key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
		if err != nil {
			return Secrets{}, failure("a secret is not valid base64")
		}
		if len(key) == 0 {
			return Secrets{}, failure("a secret is empty")
		}
		keys = append(keys, string(key))
	}
	return secretsOf(keys), nil
}

func (v StandardWebhooks) secretHeaders() []string { return []string{v.headerPrefix() + "signature"} }
