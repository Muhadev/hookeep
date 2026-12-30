package hookeep

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
)

// ErrNotImplemented is returned by the parts of the API that are still a draft.
var ErrNotImplemented = errors.New("hookeep: not implemented yet")

// Config holds the settings shared by every source. The zero value is usable.
type Config struct {
	// Logger receives operational messages. They never contain secrets,
	// signatures, payloads or the text of handler errors. The default is
	// slog.Default().
	Logger *slog.Logger

	// MaxBodyBytes is the largest request body accepted. Larger requests get
	// a 413 response. The default is 1 MiB.
	MaxBodyBytes int64

	// MaxConcurrent is the most requests handled at once. Requests over the
	// limit get a 503 response, so the provider resends them.
	MaxConcurrent int
}

// Keeper owns the settings shared by a set of webhook sources. Create one per
// app with [New].
type Keeper struct {
	config Config
}

// New returns a Keeper, or an error if the configuration is invalid.
func New(config Config) (*Keeper, error) {
	return &Keeper{config: config}, nil
}

// SourceConfig describes how to read webhooks from one provider. Every field
// is required.
type SourceConfig struct {
	// Name identifies the source, for example "stripe". Event keys are unique
	// within a source, so don't change the name once events are stored.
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
}

// Source receives webhooks from one provider. It is an [http.Handler].
type Source struct {
	config SourceConfig
}

// Source adds a provider. It returns an error if a field is missing, a secret
// is empty or the name is already used, so mistakes surface at startup.
func (k *Keeper) Source(config SourceConfig) (*Source, error) {
	return nil, ErrNotImplemented
}

// Handle registers the handler for an event type. Register every handler
// before serving requests. Like [http.ServeMux.Handle], it panics if the type
// is empty, the handler is nil or the type already has a handler.
//
// Verified events with no handler get a 200 response and are ignored.
func (s *Source) Handle(eventType string, handler HandlerFunc) {
	panic(ErrNotImplemented)
}

// ServeHTTP receives one webhook.
func (s *Source) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	http.Error(w, http.StatusText(http.StatusNotImplemented), http.StatusNotImplemented)
}

// HandlerFunc processes one event. It may run more than once for the same
// event, so use [Event.Key] to make its work safe to repeat.
//
// Returning nil means the event is done. Returning an error means it should be
// tried again, unless the error is wrapped with [Permanent].
type HandlerFunc func(ctx context.Context, event Event) error

type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// Permanent marks err as one that trying again cannot fix. The event is not
// retried, and without storage the provider gets a 200 response so that it
// stops resending. Permanent(nil) returns nil.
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
