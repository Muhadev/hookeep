package hookeep

import (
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
// signatures with [crypto/hmac.Equal], never with ==. Implement [Validator] too,
// so that a missing secret stops the app at startup.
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

// Secrets holds one or more secrets for a source. A request is accepted if it
// matches any of them, so a secret can be replaced without downtime. Printing
// or logging Secrets never shows the values.
type Secrets struct {
	// A function, because fmt and other printers show the contents of every
	// other type when it is inside an unexported field, where they can't call
	// String.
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

// NewSecrets returns the given secrets. Every value must be non-empty:
// [Keeper.Source] rejects an empty one, which usually means that an
// environment variable is not set.
func NewSecrets(current string, others ...string) Secrets {
	return secretsOf(append([]string{current}, others...))
}

// String returns a placeholder instead of the secrets.
func (s Secrets) String() string { return "[redacted]" }

// GoString keeps the secrets out of %#v output.
func (s Secrets) GoString() string { return s.String() }

// LogValue keeps the secrets out of structured logs.
func (s Secrets) LogValue() slog.Value { return slog.StringValue(s.String()) }

// Validate returns an error if there are no secrets, or if one is empty or has
// spaces or newlines around it.
func (s Secrets) Validate() error {
	if len(s.values()) == 0 {
		return failure("no secrets")
	}
	for _, value := range s.values() {
		switch strings.TrimSpace(value) {
		case "":
			return failure("a secret is empty")
		case value:
		default: // Often a newline from a file. Every webhook would be rejected.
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
		// Strict, so that a signature has only one accepted spelling.
		return base64.StdEncoding.Strict().DecodeString(s)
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
	return secrets.Validate()
}

// matchHMAC reports whether any of the signatures is the HMAC of the parts
// under any of the secrets.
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

// HMAC verifies a header that holds an HMAC of the request body, or of a
// timestamp and the body.
//
// Without a timestamp, a captured request stays valid forever. Only your own
// check for duplicate keys protects against it being sent again.
type HMAC struct {
	Header    string
	Prefix    string // Text before the signature, such as "sha256=". Optional.
	Algorithm Algorithm
	Encoding  Encoding
	Secrets   Secrets

	// Timestamp is for signatures that also cover a timestamp from another
	// header. If the timestamp is in the same header as the signature, use
	// [TimestampedHMAC].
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

// Timestamp describes a signed timestamp that has its own header. The zero
// value means that there isn't one.
type Timestamp struct {
	// Header holds the time of signing, in seconds since 1970.
	Header string

	// Format is the text that is signed before the body, with "{timestamp}"
	// in place of the timestamp. Slack, for example, uses "v0:{timestamp}:".
	Format string

	// Tolerance is how far the timestamp may be from the current time, in
	// either direction. The default is 5 minutes. Use more if the provider
	// resends events without signing them again.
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

// checkTimestamp reports whether a time in Unix seconds is recent. A zero
// tolerance means the default.
func checkTimestamp(value string, tolerance time.Duration) error {
	seconds, err := strconv.ParseUint(value, 10, 40) // Digits only, and safe for time.Unix.
	if err != nil {
		return failure("timestamp is not valid")
	}
	if tolerance == 0 {
		tolerance = defaultTolerance
	}
	if time.Since(time.Unix(int64(seconds), 0)).Abs() > tolerance {
		return failure("timestamp is too far from the current time")
	}
	return nil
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

// StandardWebhooks verifies the scheme described at
// https://www.standardwebhooks.com, which many providers use. It supports
// symmetric "v1" signatures.
type StandardWebhooks struct {
	// Secrets are the base64 secrets from the provider, with or without the
	// "whsec_" at the start.
	Secrets Secrets

	// HeaderPrefix is the start of the header names. The default is
	// "webhook-". Providers that send webhooks through Svix use "svix-".
	HeaderPrefix string

	// Tolerance is how far the timestamp may be from the current time, in
	// either direction. The default is 5 minutes.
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
			continue // Another version, such as an asymmetric signature.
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
	if v.HeaderPrefix == "" {
		return "webhook-"
	}
	return v.HeaderPrefix
}

// keys decodes the secrets.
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

// Ed25519 verifies a header that holds a hex Ed25519 signature, which is made
// with a private key that only the provider has.
type Ed25519 struct {
	Header string

	// PublicKeys are the provider's public keys, in hex. A request is accepted
	// if it matches any of them.
	PublicKeys []string

	// Timestamp is for signatures that also cover a timestamp.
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
	// Hashing first makes the lengths equal, so timing doesn't reveal the
	// secret's length.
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

// URLSecret verifies that the last part of the URL's path is a secret, as in
// https://example.com/webhooks/acme/SECRET. It is for providers that don't
// authenticate their webhooks at all but let you choose the URL. Mount the
// source with a pattern that ends in a slash, such as "/webhooks/acme/".
//
// THIS IS THE WEAKEST CHECK. Like [SharedSecret], it doesn't show that the body
// is unchanged. URLs are also often written to the logs of proxies and web
// servers, so keep this one out of yours. Treat the webhook only as a hint that
// something happened, and confirm it through the provider's API.
type URLSecret struct {
	// Secrets must each have at least 32 characters: letters, digits, "-" and
	// "_". Generate one with: openssl rand -hex 32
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

// secretHeaders names the headers that hold a signature or secret, which
// SourceConfig.KeepHeaders must not pass on.

func (v HMAC) secretHeaders() []string             { return []string{v.Header} }
func (v TimestampedHMAC) secretHeaders() []string  { return []string{v.Header} }
func (v StandardWebhooks) secretHeaders() []string { return []string{v.headerPrefix() + "signature"} }
func (v Ed25519) secretHeaders() []string          { return []string{v.Header} }
func (v SharedSecret) secretHeaders() []string     { return []string{v.Header} }
