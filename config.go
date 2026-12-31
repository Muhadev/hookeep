package hookeep

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/muhadev/hookeep/internal/reason"
)

// SourceConfig describes how to read webhooks from one provider. Name, Verifier,
// Type and Key are required.
type SourceConfig struct {
	// Name identifies the source. Don't change it once you have saved events.
	Name string

	Verifier Verifier

	// Type reads the event type, which selects the handler.
	Type Extractor

	// Key reads the value that identifies the event. It must stay the same when
	// the provider resends it, and should come from signed content.
	Key Extractor

	// Setup answers URL checks, for providers that send them.
	Setup Setup

	// MaxBodyBytes overrides [Config.MaxBodyBytes] if set.
	MaxBodyBytes int64

	// KeepHeaders names request headers to copy to [Event.Header]. Headers
	// usually aren't signed. Never list one that holds a secret.
	KeepHeaders []string
}

// Source adds a provider. It returns an error if the configuration is invalid or
// the name is taken.
func (k *Keeper) Source(config SourceConfig) (*Source, error) {
	if err := checkValue(config.Name); err != nil {
		return nil, fmt.Errorf("hookeep: source name: %w", err)
	}
	for _, field := range []struct {
		name  string
		value any
	}{
		{"Verifier", config.Verifier},
		{"Type", config.Type},
		{"Key", config.Key},
	} {
		if err := validate(field.value); err != nil {
			return nil, fmt.Errorf("hookeep: source %q: %s: %w", config.Name, field.name, err)
		}
	}

	if config.MaxBodyBytes < 0 {
		return nil, fmt.Errorf("hookeep: source %q: MaxBodyBytes is negative", config.Name)
	}
	config.MaxBodyBytes = cmp.Or(config.MaxBodyBytes, k.maxBodyBytes)
	if err := checkKeepHeaders(config); err != nil {
		return nil, fmt.Errorf("hookeep: source %q: KeepHeaders: %w", config.Name, err)
	}
	config.KeepHeaders = slices.Clone(config.KeepHeaders)

	k.mu.Lock()
	defer k.mu.Unlock()
	if k.names[config.Name] {
		return nil, fmt.Errorf("hookeep: source %q already exists", config.Name)
	}
	k.names[config.Name] = true
	return &Source{
		keeper:     k,
		config:     config,
		handlers:   make(map[string]HandlerFunc),
		slots:      make(chan struct{}, k.maxConcurrent),
		largeSlots: make(chan struct{}, k.maxConcurrent),
		hugeSlots:  make(chan struct{}, min(k.maxConcurrent, maxHuge)),
		unhandled:  &typeSet{},
	}, nil
}

func checkKeepHeaders(config SourceConfig) error {
	secret := []string{"Authorization", "Proxy-Authorization", "Cookie"}
	// secretHeaders names the headers that KeepHeaders must refuse.
	if v, ok := config.Verifier.(interface{ secretHeaders() []string }); ok {
		secret = append(secret, v.secretHeaders()...)
	}
	for _, name := range config.KeepHeaders {
		if name == "" {
			return failure("a header name is empty")
		}
		for _, s := range secret {
			if strings.EqualFold(name, s) {
				return fmt.Errorf("%s holds a secret or signature", s)
			}
		}
	}
	return nil
}

// Validator is an optional interface for a [Verifier] or [Extractor] that checks
// its own settings at startup. Its error may be logged, so leave secrets out.
type Validator interface {
	Validate() error
}

func validate(v any) error {
	if v == nil {
		return failure("missing")
	}
	if v, ok := v.(Validator); ok {
		return v.Validate()
	}
	return nil
}

// failure is an error whose text is safe to log.
type failure = reason.Fixed
