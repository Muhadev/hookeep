package hookeep

import (
	"log/slog"
	"strings"
)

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
