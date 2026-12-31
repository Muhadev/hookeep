package hookeep

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/muhadev/hookeep/internal/reason"
)

const (
	defaultMaxBodyBytes  = 1 << 20
	defaultMaxConcurrent = 100
	defaultReadTimeout   = 10 * time.Second
)

const (
	// Bodies up to this size are read without taking a slot.
	smallBodyBytes = 32 << 10
	// Above this size, only maxHuge bodies are read at once.
	hugeBodyBytes = 1 << 20
	maxHuge       = 4
)

// Config holds the settings shared by every source. The zero value is usable.
type Config struct {
	// Logger defaults to slog.Default(). Secrets, payloads and the text of your
	// errors are never logged.
	Logger *slog.Logger

	// MaxBodyBytes limits the request body, 1 MiB by default. A source can
	// override it.
	MaxBodyBytes int64

	// MaxConcurrent limits how many webhooks each source handles at once, 100 by
	// default. The rest get a 503.
	MaxConcurrent int

	// ReadTimeout limits how long a client may take to send the body, 10 seconds
	// by default. A shorter ReadTimeout on your [net/http.Server] wins.
	ReadTimeout time.Duration

	// Observe is called after each response, for metrics. It must be quick and
	// safe for concurrent use.
	Observe func(ctx context.Context, result Result)
}

// Keeper owns the settings shared by a set of sources. Create one with [New].
type Keeper struct {
	logger        *slog.Logger
	maxBodyBytes  int64
	maxConcurrent int
	readTimeout   time.Duration
	warnNoTimeout sync.Once
	observe       func(context.Context, Result)

	mu    sync.Mutex
	names map[string]bool
}

// New returns a Keeper, or an error if the configuration is invalid.
func New(config Config) (*Keeper, error) {
	if config.MaxBodyBytes < 0 {
		return nil, errors.New("hookeep: MaxBodyBytes is negative")
	}
	if config.MaxConcurrent < 0 {
		return nil, errors.New("hookeep: MaxConcurrent is negative")
	}
	if config.ReadTimeout < 0 {
		return nil, errors.New("hookeep: ReadTimeout is negative")
	}
	return &Keeper{
		logger:        cmp.Or(config.Logger, slog.Default()),
		maxBodyBytes:  cmp.Or(config.MaxBodyBytes, defaultMaxBodyBytes),
		maxConcurrent: cmp.Or(config.MaxConcurrent, defaultMaxConcurrent),
		readTimeout:   cmp.Or(config.ReadTimeout, defaultReadTimeout),
		observe:       config.Observe,
		names:         make(map[string]bool),
	}, nil
}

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

// Setup answers a provider's setup requests, which are not events.
type Setup struct {
	// Get answers GET requests. They aren't signed, so check the provider's token
	// and never compute the reply from a secret.
	Get func(ctx context.Context, r Request) (Reply, error)

	// Post answers verified POST requests. It returns false for ordinary events.
	Post func(ctx context.Context, r Request) (Reply, bool, error)
}

// Reply is the response to a setup request.
type Reply struct {
	// ContentType defaults to plain text.
	ContentType string

	Body []byte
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

// HandlerFunc processes one event. It may run more than once for the same event,
// so make its work safe to repeat.
//
// Return an error to have the event resent, or wrap it with [Permanent] if trying
// again can't help. Pass ctx on: a stuck handler can't be stopped.
type HandlerFunc func(ctx context.Context, event Event) error

type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// Permanent marks err as one that trying again can't fix, so the provider gets a
// 200. Permanent(nil) returns nil.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &permanentError{err}
}

// IsPermanent reports whether err, or an error it wraps, came from [Permanent].
func IsPermanent(err error) bool {
	var p *permanentError
	return errors.As(err, &p)
}
