package hookeep

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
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

// String describes the request without its contents.
func (r Request) String() string { return fmt.Sprintf("Request{Body:[%d bytes]}", len(r.Body)) }

// GoString keeps the contents out of %#v output.
func (r Request) GoString() string { return r.String() }

// LogValue keeps the contents out of structured logs.
func (r Request) LogValue() slog.Value { return slog.StringValue(r.String()) }

// header returns the value of a header that must appear exactly once.
func (r Request) header(name string) (string, error) {
	values := r.Header.Values(name)
	switch {
	case len(values) == 0 || len(values) == 1 && values[0] == "":
		return "", failure("header is missing")
	case len(values) > 1:
		return "", failure("header appears more than once")
	}
	return values[0], nil
}

// Verifier checks that a request came from the provider. A nil error accepts
// the request. Any error rejects it with a 401 response. The text of a custom
// verifier's error is neither sent nor logged.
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

func (f VerifierFunc) validate() error {
	if f == nil {
		return failure("missing")
	}
	return nil
}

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

func (s Secrets) validate() error {
	if len(s.values) == 0 {
		return failure("no secrets")
	}
	for _, value := range s.values {
		if strings.TrimSpace(value) == "" {
			return failure("a secret is empty")
		}
	}
	return nil
}

// Algorithm is the hash used by an HMAC signature. It has no default.
type Algorithm int

// The supported algorithms.
const (
	SHA256 Algorithm = iota + 1
	SHA512
)

func (a Algorithm) new() func() hash.Hash {
	switch a {
	case SHA256:
		return sha256.New
	case SHA512:
		return sha512.New
	}
	return nil
}

// Encoding is how a signature is written in its header. It has no default.
type Encoding int

// The supported encodings.
const (
	Hex Encoding = iota + 1
	Base64
)

func (e Encoding) decode(s string) ([]byte, error) {
	switch e {
	case Hex:
		return hex.DecodeString(s)
	case Base64:
		return base64.StdEncoding.DecodeString(s)
	}
	return nil, failure("unknown encoding")
}

// Limits on what a timestamped signature header may contain.
const (
	maxSignatureHeader = 4096
	maxSignatures      = 10
	defaultTolerance   = 5 * time.Minute
)

func validateHMAC(header string, algorithm Algorithm, secrets Secrets) error {
	if header == "" {
		return failure("no header name")
	}
	if algorithm.new() == nil {
		return failure("unknown algorithm")
	}
	return secrets.validate()
}

// matchHMAC reports whether any of the signatures is the HMAC of the parts
// under any of the secrets.
func matchHMAC(algorithm Algorithm, secrets Secrets, signatures [][]byte, parts ...[]byte) bool {
	matched := false
	for _, secret := range secrets.values {
		mac := hmac.New(algorithm.new(), []byte(secret))
		for _, part := range parts {
			mac.Write(part)
		}
		sum := mac.Sum(nil)
		for _, signature := range signatures {
			if hmac.Equal(sum, signature) {
				matched = true
			}
		}
	}
	return matched
}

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
func (v HMAC) Verify(ctx context.Context, r Request) error {
	if err := v.validate(); err != nil {
		return err
	}
	value, err := r.header(v.Header)
	if err != nil {
		return err
	}
	encoded, ok := strings.CutPrefix(value, v.Prefix)
	if !ok {
		return failure("signature prefix is missing")
	}
	signature, err := v.Encoding.decode(encoded)
	if err != nil {
		return failure("signature is not encoded as expected")
	}
	if !matchHMAC(v.Algorithm, v.Secrets, [][]byte{signature}, r.Body) {
		return failure("signature doesn't match")
	}
	return nil
}

func (v HMAC) validate() error {
	if v.Encoding != Hex && v.Encoding != Base64 {
		return failure("unknown encoding")
	}
	return validateHMAC(v.Header, v.Algorithm, v.Secrets)
}

// TimestampedHMAC verifies a header such as "t=1700000000,v1=5257a8...", where
// the signature is a hex HMAC of the timestamp, a full stop and the body.
// There may be several v1 entries, and one match is enough. Entries other than t
// and v1 are ignored.
type TimestampedHMAC struct {
	Header    string
	Algorithm Algorithm
	Secrets   Secrets

	// Tolerance is how far the timestamp may be from the current time, in
	// either direction. The default is 5 minutes.
	Tolerance time.Duration
}

// Verify implements [Verifier].
func (v TimestampedHMAC) Verify(ctx context.Context, r Request) error {
	if err := v.validate(); err != nil {
		return err
	}
	value, err := r.header(v.Header)
	if err != nil {
		return err
	}
	timestamp, signatures, err := parseTimestamped(value)
	if err != nil {
		return err
	}
	seconds, err := strconv.ParseUint(timestamp, 10, 40) // Digits only, and safe for time.Unix.
	if err != nil {
		return failure("timestamp is not valid")
	}
	tolerance := v.Tolerance
	if tolerance == 0 {
		tolerance = defaultTolerance
	}
	if time.Since(time.Unix(int64(seconds), 0)).Abs() > tolerance {
		return failure("timestamp is too far from the current time")
	}
	if !matchHMAC(v.Algorithm, v.Secrets, signatures, []byte(timestamp), []byte("."), r.Body) {
		return failure("signature doesn't match")
	}
	return nil
}

func (v TimestampedHMAC) validate() error {
	if v.Tolerance < 0 {
		return failure("tolerance is negative")
	}
	return validateHMAC(v.Header, v.Algorithm, v.Secrets)
}

// parseTimestamped reads the t and v1 entries of a signature header.
func parseTimestamped(header string) (timestamp string, signatures [][]byte, err error) {
	if len(header) > maxSignatureHeader {
		return "", nil, failure("signature header is too long")
	}
	for entry := range strings.SplitSeq(header, ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(entry), "=")
		switch name {
		case "t":
			if timestamp != "" {
				return "", nil, failure("more than one timestamp")
			}
			timestamp = value
		case "v1":
			signature, err := hex.DecodeString(value)
			if err != nil {
				return "", nil, failure("signature is not encoded as expected")
			}
			signatures = append(signatures, signature)
		}
	}
	switch {
	case timestamp == "":
		return "", nil, failure("no timestamp")
	case len(signatures) == 0:
		return "", nil, failure("no v1 signature")
	case len(signatures) > maxSignatures:
		return "", nil, failure("too many signatures")
	}
	return timestamp, signatures, nil
}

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
func (v SharedSecret) Verify(ctx context.Context, r Request) error {
	if err := v.validate(); err != nil {
		return err
	}
	value, err := r.header(v.Header)
	if err != nil {
		return err
	}
	// Hashing first makes the lengths equal, so timing doesn't reveal the
	// secret's length.
	got := sha256.Sum256([]byte(value))
	matched := false
	for _, secret := range v.Secrets.values {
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

func (v SharedSecret) validate() error {
	if v.Header == "" {
		return failure("no header name")
	}
	return v.Secrets.validate()
}
