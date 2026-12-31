package hookeep

import (
	"net/http"
	"time"
)

// Result describes how a request was dealt with. It never holds secrets, payloads
// or keys.
type Result struct {
	Source string

	// Type is set only for verified events that have a handler.
	Type string

	Outcome Outcome

	// Status is the HTTP status of the response.
	Status int

	// Duration includes reading the body and running the handler.
	Duration time.Duration
}

// Outcome says what happened to a request. It suits a metric label.
type Outcome string

// The outcomes.
const (
	Handled          Outcome = "handled"            // The handler succeeded.
	Ignored          Outcome = "ignored"            // No handler for the event type.
	SetupAnswered    Outcome = "setup"              // A provider's setup request was answered.
	HandlerFailed    Outcome = "handler_failed"     // The provider is told to resend.
	HandlerGaveUp    Outcome = "handler_gave_up"    // The handler returned a Permanent error.
	Panicked         Outcome = "panicked"           // Your code panicked. The provider is told to resend.
	Unverified       Outcome = "unverified"         // Wrong or missing signature, or a refused setup request.
	Unreadable       Outcome = "unreadable"         // The body, type or key couldn't be read.
	TooLarge         Outcome = "too_large"          // The body is over MaxBodyBytes.
	Overloaded       Outcome = "overloaded"         // Too many requests at once.
	MethodNotAllowed Outcome = "method_not_allowed" // Not a POST request.
)

func (o Outcome) status() int {
	switch o {
	case Handled, Ignored, SetupAnswered, HandlerGaveUp:
		return http.StatusOK
	case Unverified:
		return http.StatusUnauthorized
	case Unreadable:
		return http.StatusBadRequest
	case TooLarge:
		return http.StatusRequestEntityTooLarge
	case Overloaded:
		return http.StatusServiceUnavailable
	case MethodNotAllowed:
		return http.StatusMethodNotAllowed
	}
	return http.StatusInternalServerError
}
