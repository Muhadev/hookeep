package hookeep

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// maxValueBytes limits event types, keys and source names.
const maxValueBytes = 255

// Extractor reads a value, such as the event type or key, from a verified request.
// The request gets a 400 on an error, or if the value is empty, over 255 bytes or
// not valid text.
type Extractor interface {
	Extract(r Request) (string, error)
}

// ExtractorFunc lets a function act as an [Extractor].
type ExtractorFunc func(r Request) (string, error)

// Extract calls f.
func (f ExtractorFunc) Extract(r Request) (string, error) { return f(r) }

// Validate implements [Validator].
func (f ExtractorFunc) Validate() error {
	if f == nil {
		return failure("missing")
	}
	return nil
}

func extract(e Extractor, r Request) (string, error) {
	value, err := e.Extract(r)
	if err != nil {
		return "", err
	}
	return value, checkValue(value)
}

func checkValue(value string) error {
	switch {
	case value == "":
		return failure("value is empty")
	case len(value) > maxValueBytes:
		return failure("value is too long")
	case !utf8.ValidString(value):
		return failure("value is not valid UTF-8")
	case strings.Contains(value, "\x00"):
		return failure("value contains a zero byte")
	}
	return nil
}

// FromJSON reads a string or whole number from a JSON body. The path names each
// nested field: FromJSON("data", "id") reads {"data":{"id":...}}.
func FromJSON(path ...string) Extractor { return jsonExtractor(path) }

type jsonExtractor []string

func (path jsonExtractor) Validate() error {
	if len(path) == 0 {
		return failure("no JSON field")
	}
	return nil
}

func (path jsonExtractor) Extract(r Request) (string, error) {
	if err := path.Validate(); err != nil {
		return "", err
	}
	raw := json.RawMessage(r.Body)
	for _, name := range path {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			return "", failure("body is not JSON of the expected shape")
		}
		field, ok := object[name]
		if !ok {
			return "", failure("JSON field is missing")
		}
		raw = field
	}

	// Keep numbers as text: float64 would round large IDs.
	if isWholeNumber(string(raw)) {
		return string(raw), nil
	}
	if raw[0] != '"' {
		return "", failure("JSON field is not a string or whole number")
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", failure("body is not JSON of the expected shape")
	}
	// The decoder replaces invalid text with U+FFFD, which could make two keys equal.
	if strings.ContainsRune(value, utf8.RuneError) {
		return "", failure("JSON field is not valid text")
	}
	return value, nil
}

func isWholeNumber(s string) bool {
	digits := strings.TrimPrefix(s, "-")
	return digits != "" && strings.Trim(digits, "0123456789") == ""
}

// FromHeader reads a request header, which must appear exactly once. Headers
// usually aren't signed, so prefer [FromJSON] for keys.
func FromHeader(name string) Extractor { return headerExtractor(name) }

type headerExtractor string

func (name headerExtractor) Validate() error {
	if name == "" {
		return failure("no header name")
	}
	return nil
}

func (name headerExtractor) Extract(r Request) (string, error) { return r.header(string(name)) }

// BodyHash hashes the whole body, for events that have no ID. Use it only if every
// body contains something unique, such as the time of the event.
func BodyHash() Extractor {
	return ExtractorFunc(func(r Request) (string, error) {
		sum := sha256.Sum256(r.Body)
		return hex.EncodeToString(sum[:]), nil
	})
}

// Join combines several values into one key. Every value must be present.
func Join(extractors ...Extractor) Extractor { return joinExtractor(extractors) }

type joinExtractor []Extractor

func (j joinExtractor) Validate() error {
	if len(j) == 0 {
		return failure("nothing to join")
	}
	for _, e := range j {
		if err := validate(e); err != nil {
			return err
		}
	}
	return nil
}

// escapeSeparator keeps ("a:b", "c") different from ("a", "b:c").
var escapeSeparator = strings.NewReplacer(`\`, `\\`, `:`, `\:`)

func (j joinExtractor) Extract(r Request) (string, error) {
	values := make([]string, len(j))
	for i, e := range j {
		value, err := extract(e, r)
		if err != nil {
			return "", err
		}
		values[i] = escapeSeparator.Replace(value)
	}
	return strings.Join(values, ":"), nil
}
