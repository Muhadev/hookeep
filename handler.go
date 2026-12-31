package hookeep

import (
	"context"
	"errors"
)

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
