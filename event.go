package hookeep

import (
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// Event is a verified webhook.
//
// Request headers are left out unless [SourceConfig.KeepHeaders] names them,
// because some providers send the shared secret itself in one. Printing or
// logging an Event shows its payload size, but not its payload or headers.
type Event struct {
	// Source is the name of the source that received the event.
	Source string

	// Type is the event type, for example "invoice.paid".
	Type string

	// Key identifies the event within its source.
	Key string

	// Payload is the request body, exactly as the provider sent it.
	Payload []byte

	// Header holds the headers named in [SourceConfig.KeepHeaders], and is
	// otherwise empty. HEADERS USUALLY AREN'T SIGNED, so don't trust them the
	// way you trust the payload.
	Header http.Header

	// ReceivedAt is when this app received the event.
	ReceivedAt time.Time
}

// String describes the event without its payload.
func (e Event) String() string {
	return fmt.Sprintf("Event{Source:%q Type:%q Key:%q Payload:[%d bytes]}",
		e.Source, e.Type, e.Key, len(e.Payload))
}

// GoString keeps the payload out of %#v output.
func (e Event) GoString() string { return e.String() }

// LogValue keeps the payload out of structured logs.
func (e Event) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("source", e.Source),
		slog.String("type", e.Type),
		slog.String("key", e.Key),
		slog.Int("payload_bytes", len(e.Payload)),
	)
}
