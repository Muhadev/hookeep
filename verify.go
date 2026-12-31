package hookeep

import (
	"cmp"
	"context"
	"crypto/ed25519"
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

// Request is what verifiers and extractors see. They must not modify it.
type Request struct {
	// URL can differ from the one the provider called if there is a proxy.
	URL *url.URL

	Header http.Header

	// Body is the raw request body, which signatures cover byte for byte.
	Body []byte
}

// String describes the request without its contents.
func (r Request) String() string { return fmt.Sprintf("Request{Body:[%d bytes]}", len(r.Body)) }

// GoString implements [fmt.GoStringer].
func (r Request) GoString() string { return r.String() }

// LogValue implements [slog.LogValuer].
func (r Request) LogValue() slog.Value { return slog.StringValue(r.String()) }

// header returns a header that must appear exactly once.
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

// Secrets holds one or more secrets, any of which is accepted, so one can be
// replaced without downtime. Printing or logging it never shows the values.
type Secrets struct {
	// A func, because fmt can print anything else that is in an unexported field.
	get func() []string
}

func (s Secrets) values() []string {
	if s.get == nil {
		return nil
	}
	return s.get()
}

func secretsOf(values []string) Secrets {
	return Secrets{get: func() []string { return values }}
}

// NewSecrets returns the given secrets. [Keeper.Source] rejects empty ones.
func NewSecrets(current string, others ...string) Secrets {
	return secretsOf(append([]string{current}, others...))
}

// String returns a placeholder.
func (s Secrets) String() string { return "[redacted]" }

// GoString implements [fmt.GoStringer].
func (s Secrets) GoString() string { return s.String() }

// LogValue implements [slog.LogValuer].
func (s Secrets) LogValue() slog.Value { return slog.StringValue(s.String()) }

// Validate returns an error if there are no secrets, or if one is empty or
// surrounded by whitespace.
func (s Secrets) Validate() error {
	if len(s.values()) == 0 {
		return failure("no secrets")
	}
	for _, value := range s.values() {
		switch strings.TrimSpace(value) {
		case "":
			return failure("a secret is empty")
		case value:
		default:
			return failure("a secret starts or ends with a space or newline")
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
		// Strict, so that each signature has only one accepted spelling.
		return base64.StdEncoding.Strict().DecodeString(s)
	}
	return nil, failure("unknown encoding")
}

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
	return secrets.Validate()
}

// matchHMAC reports whether any signature is the HMAC of the parts under any
// secret.
func matchHMAC(algorithm Algorithm, secrets Secrets, signatures [][]byte, parts ...[]byte) bool {
	matched := false
	for _, secret := range secrets.values() {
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

// HMAC verifies a header that holds an HMAC of the body, or of a timestamp and the
// body. Without a timestamp, a captured request stays valid forever.
type HMAC struct {
	Header    string
	Prefix    string // Text before the signature, such as "sha256=". Optional.
	Algorithm Algorithm
	Encoding  Encoding
	Secrets   Secrets

	// Timestamp is for signatures that cover a timestamp from another header.
	Timestamp Timestamp
}

// Verify implements [Verifier].
func (v HMAC) Verify(ctx context.Context, r Request) error {
	if err := v.Validate(); err != nil {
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
	before, err := v.Timestamp.signedText(r)
	if err != nil {
		return err
	}
	if !matchHMAC(v.Algorithm, v.Secrets, [][]byte{signature}, []byte(before), r.Body) {
		return failure("signature doesn't match")
	}
	return nil
}

// Validate implements [Validator].
func (v HMAC) Validate() error {
	if v.Encoding != Hex && v.Encoding != Base64 {
		return failure("unknown encoding")
	}
	if err := v.Timestamp.validate(); err != nil {
		return err
	}
	return validateHMAC(v.Header, v.Algorithm, v.Secrets)
}

// Timestamp describes a signed timestamp in its own header. The zero value means
// that there isn't one.
type Timestamp struct {
	// Header holds the time of signing, in Unix seconds.
	Header string

	// Format is the text signed before the body, such as "v0:{timestamp}:".
	Format string

	// Tolerance is how old or early a request may be. The default is 5 minutes.
	Tolerance time.Duration
}

const timestampPlaceholder = "{timestamp}"

func (t Timestamp) validate() error {
	switch {
	case t == Timestamp{}:
		return nil
	case t.Header == "":
		return failure("no timestamp header name")
	case strings.Count(t.Format, timestampPlaceholder) != 1:
		return failure("timestamp format must contain {timestamp} once")
	case t.Tolerance < 0:
		return failure("tolerance is negative")
	}
	return nil
}

// signedText checks the timestamp and returns the text signed before the body.
func (t Timestamp) signedText(r Request) (string, error) {
	if t == (Timestamp{}) {
		return "", nil
	}
	value, err := r.header(t.Header)
	if err != nil {
		return "", failure("timestamp header is missing or repeated")
	}
	if err := checkTimestamp(value, t.Tolerance); err != nil {
		return "", err
	}
	return strings.Replace(t.Format, timestampPlaceholder, value, 1), nil
}

func checkTimestamp(value string, tolerance time.Duration) error {
	seconds, err := strconv.ParseUint(value, 10, 40) // 40 bits are safe for time.Unix.
	if err != nil {
		return failure("timestamp is not valid")
	}
	if time.Since(time.Unix(int64(seconds), 0)).Abs() > cmp.Or(tolerance, defaultTolerance) {
		return failure("timestamp is too far from the current time")
	}
	return nil
}

// TimestampedHMAC verifies a header such as "t=1700000000,v1=5257a8...", where v1
// is a hex HMAC of the timestamp, a full stop and the body. One matching v1 entry
// is enough.
type TimestampedHMAC struct {
	Header    string
	Algorithm Algorithm
	Secrets   Secrets

	// Tolerance is how old or early a request may be. The default is 5 minutes.
	Tolerance time.Duration
}

// Verify implements [Verifier].
func (v TimestampedHMAC) Verify(ctx context.Context, r Request) error {
	if err := v.Validate(); err != nil {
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
	if err := checkTimestamp(timestamp, v.Tolerance); err != nil {
		return err
	}
	if !matchHMAC(v.Algorithm, v.Secrets, signatures, []byte(timestamp), []byte("."), r.Body) {
		return failure("signature doesn't match")
	}
	return nil
}

// Validate implements [Validator].
func (v TimestampedHMAC) Validate() error {
	if v.Tolerance < 0 {
		return failure("tolerance is negative")
	}
	return validateHMAC(v.Header, v.Algorithm, v.Secrets)
}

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

// secretHeaders names the headers that KeepHeaders must refuse.

func (v HMAC) secretHeaders() []string             { return []string{v.Header} }
func (v TimestampedHMAC) secretHeaders() []string  { return []string{v.Header} }
func (v StandardWebhooks) secretHeaders() []string { return []string{v.headerPrefix() + "signature"} }
func (v Ed25519) secretHeaders() []string          { return []string{v.Header} }
func (v SharedSecret) secretHeaders() []string     { return []string{v.Header} }
