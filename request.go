package hookeep

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
)

// Request is what verifiers and extractors see. They must not modify it.
type Request struct {
	// URL can differ from the one the provider called if there is a proxy.
	URL *url.URL

	Header http.Header

	// Body is the raw request body, which signatures cover byte for byte.
	Body []byte
}

// String describes the request without its contents.
func (r Request) String() string { return fmt.Sprintf("Request{Body:[%d bytes]}", len(r.Body)) }

// GoString implements [fmt.GoStringer].
func (r Request) GoString() string { return r.String() }

// LogValue implements [slog.LogValuer].
func (r Request) LogValue() slog.Value { return slog.StringValue(r.String()) }

// header returns a header that must appear exactly once.
func (r Request) header(name string) (string, error) {
	values := r.Header.Values(name)
	switch {
	case len(values) == 0 || len(values) == 1 && values[0] == "":
		return "", failure("header is missing")
	case len(values) > 1:
		return "", failure("header appears more than once")
	}
	return values[0], nil
}
