package hookeep

// Extractor reads a value, such as the event type or key, from a verified
// request. An error or an empty value gets a 400 response. The error's text is
// neither sent nor logged.
type Extractor func(r Request) (string, error)

// FromJSON reads a string or whole number from a JSON body. The path names
// each nested field in turn: FromJSON("data", "id") reads {"data":{"id":...}}.
func FromJSON(path ...string) Extractor {
	return func(Request) (string, error) { return "", ErrNotImplemented }
}

// FromHeader reads a request header. Most providers don't sign their headers,
// so prefer [FromJSON] for keys.
func FromHeader(name string) Extractor {
	return func(Request) (string, error) { return "", ErrNotImplemented }
}

// Join combines several values into one, for providers whose events have no
// unique ID of their own. Different lists of values never give the same
// result.
func Join(extractors ...Extractor) Extractor {
	return func(Request) (string, error) { return "", ErrNotImplemented }
}
