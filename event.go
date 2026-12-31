package hookeep

import (
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// Event is a verified webhook. Printing or logging it doesn't show the payload or
// headers.
type Event struct {
	Source string

	Type string

	// Key identifies the event within its source.
	Key string

	// Payload is the raw request body.
	Payload []byte

	// Header holds the headers named in [SourceConfig.KeepHeaders]. They usually
	// aren't signed.
	Header http.Header

	ReceivedAt time.Time
}

// String describes the event without its payload.
func (e Event) String() string {
	return fmt.Sprintf("Event{Source:%q Type:%q Key:%q Payload:[%d bytes]}",
		e.Source, e.Type, e.Key, len(e.Payload))
}

// GoString implements [fmt.GoStringer].
func (e Event) GoString() string { return e.String() }

// LogValue implements [slog.LogValuer].
func (e Event) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("source", e.Source),
		slog.String("type", e.Type),
		slog.String("key", e.Key),
		slog.Int("payload_bytes", len(e.Payload)),
	)
}
