package hookeep

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"strconv"
	"strings"
	"time"
)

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

func (v HMAC) secretHeaders() []string { return []string{v.Header} }

func (v TimestampedHMAC) secretHeaders() []string { return []string{v.Header} }
