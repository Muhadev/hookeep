package hookeep

import (
	"cmp"
	"context"
	"net/http"
)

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

// write sends the reply, or an empty 200 if r is nil, and returns the status.
func (r *Reply) write(w http.ResponseWriter) int {
	if r == nil {
		w.WriteHeader(http.StatusOK)
		return http.StatusOK
	}
	if len(r.Body) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return http.StatusNoContent
	}
	// Replies can echo request text, so don't let browsers treat it as HTML.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", cmp.Or(r.ContentType, "text/plain; charset=utf-8"))
	_, _ = w.Write(r.Body)
	return http.StatusOK
}
