package hookeep

import (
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

	// smallBodyBytes is how much of a body is read before the request counts
	// towards any limit. Most webhooks are smaller.
	smallBodyBytes = 32 << 10

	// Bodies over hugeBodyBytes are rare and costly, so few are read at once.
	hugeBodyBytes = 1 << 20
	maxHuge       = 4
)

// Config holds the settings shared by every source. The zero value is usable.
type Config struct {
	// Logger receives operational messages. They never contain secrets,
	// signatures, payloads, or the text of errors and panics from your code.
	// The default is the value of slog.Default() when New is called.
	Logger *slog.Logger

	// MaxBodyBytes is the largest request body accepted. Larger requests get
	// a 413 response. The default is 1 MiB. It protects your server's memory:
	// a body must be read before its signature can be checked, so strangers
	// could otherwise fill it. Raise or lower it to suit your app.
	//
	// If a source sets its own MaxBodyBytes, that is used instead, as in
	// providers.GitHub and providers.Meta.
	MaxBodyBytes int64

	// MaxConcurrent is the most webhooks that EACH source verifies and handles
	// at once, so a slow handler for one provider can't block the others.
	// Requests over the limit get a 503 response, which tells the provider to
	// resend them. The default is 100.
	//
	// A request counts once its body has been read, so slow clients can't block
	// webhooks. Bodies over 32 KiB also need a place in a second limit of the
	// same size while they are read, because they use more memory. No more than
	// 4 bodies over 1 MiB are read at once for each source.
	MaxConcurrent int

	// ReadTimeout is how long a client may take to send the body. Slower ones
	// are disconnected, so they can't fill the limits on large bodies. The
	// default is 10 seconds. A shorter ReadTimeout on your [net/http.Server] is
	// used instead.
	//
	// Middleware that wraps the [net/http.ResponseWriter] without an Unwrap
	// method prevents this. A warning is then logged, unless your server has a
	// ReadTimeout of its own.
	ReadTimeout time.Duration

	// Observe is called after each response, for metrics. It runs during the
	// request, so it must be quick and safe to call from several goroutines. If
	// it panics, the panic is recovered. Leave it out if you don't need it.
	Observe func(ctx context.Context, result Result)
}

// Keeper owns the settings shared by a set of webhook sources. Create one per
// app with [New].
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
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	if config.MaxBodyBytes == 0 {
		config.MaxBodyBytes = defaultMaxBodyBytes
	}
	if config.MaxConcurrent == 0 {
		config.MaxConcurrent = defaultMaxConcurrent
	}
	if config.ReadTimeout == 0 {
		config.ReadTimeout = defaultReadTimeout
	}
	return &Keeper{
		logger:        config.Logger,
		maxBodyBytes:  config.MaxBodyBytes,
		maxConcurrent: config.MaxConcurrent,
		readTimeout:   config.ReadTimeout,
		observe:       config.Observe,
		names:         make(map[string]bool),
	}, nil
}

// SourceConfig describes how to read webhooks from one provider. Every field
// is required except Setup, MaxBodyBytes and KeepHeaders. The providers package
// has ready-made ones.
type SourceConfig struct {
	// Name identifies the source, for example "stripe". Event keys are unique
	// within a source, so don't change the name once you have saved events.
	Name string

	// Verifier checks that a request really came from the provider.
	Verifier Verifier

	// Type reads the event type, which selects the handler.
	Type Extractor

	// Key reads the value that identifies the event, which must be the same
	// each time the provider resends it. Prefer a value covered by the
	// signature: an attacker can change an unsigned header on a captured
	// request to make it look like a new event.
	Key Extractor

	// Setup answers the requests that some providers send to check that the
	// URL is yours. Leave it out if the provider doesn't.
	Setup Setup

	// MaxBodyBytes replaces [Config.MaxBodyBytes] for this source, for
	// providers that send larger webhooks. Zero means no change.
	MaxBodyBytes int64

	// KeepHeaders names request headers to copy to [Event.Header], for
	// providers that put something your handler needs there. Headers that hold
	// credentials, or the signature that a built-in verifier checks, are
	// refused. With your own verifier, don't list one that holds a secret.
	//
	// HEADERS USUALLY AREN'T SIGNED, so an attacker who captured a request can
	// change them.
	KeepHeaders []string
}

// Setup answers a provider's setup requests, which need a particular reply and
// are not events.
type Setup struct {
	// Get answers GET requests, which get a 405 response without it. An error
	// gets a 401 response.
	//
	// Providers don't sign these requests, so ANYONE can send one. Check the
	// token if the provider sends one, and never use a secret to compute the
	// reply: that would let strangers use your app to sign text for them.
	Get func(ctx context.Context, r Request) (Reply, error)

	// Post answers setup requests that arrive like events. It is called after
	// the request has been verified. It returns false for ordinary events, and
	// an error gets a 400 response.
	Post func(ctx context.Context, r Request) (Reply, bool, error)
}

// Reply is the response to a setup request. The status is 200, or 204 if there
// is no body.
type Reply struct {
	// ContentType is the type of the body. The default is plain text.
	ContentType string

	Body []byte
}

// Source adds a provider. It returns an error if a field is missing, a secret
// is empty or the name is already used, so mistakes surface at startup.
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
	if config.MaxBodyBytes == 0 {
		config.MaxBodyBytes = k.maxBodyBytes
	}
	if err := checkKeepHeaders(config); err != nil {
		return nil, fmt.Errorf("hookeep: source %q: KeepHeaders: %w", config.Name, err)
	}
	config.KeepHeaders = slices.Clone(config.KeepHeaders) // The caller may change theirs.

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

// Validator is an optional interface for a [Verifier] or [Extractor] that can
// check its own settings, such as whether its secret is missing.
// [Keeper.Source] calls Validate and returns its error, so don't put the secret
// in the text.
type Validator interface {
	Validate() error
}

// validate reports whether a verifier or extractor is set up correctly.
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

// HandlerFunc processes one event. It may run more than once for the same
// event, so use [Event.Key] to make its work safe to repeat.
//
// Returning nil means the event is done. Returning an error means it should be
// tried again, unless the error is wrapped with [Permanent]. hookeep doesn't log
// the error's text, which may contain payload data, so log what you need.
//
// The handler runs during the request, and ctx is cancelled if the provider
// disconnects. Pass ctx to database and API calls. hookeep can't stop a handler
// that ignores it, and a stuck one keeps its place in [Config.MaxConcurrent].
type HandlerFunc func(ctx context.Context, event Event) error

type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// Permanent marks err as one that trying again cannot fix. The provider gets a
// 200 response so that it stops resending. Permanent(nil) returns nil.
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
