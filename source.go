package hookeep

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"
)

// Source receives webhooks from one provider. It is an [http.Handler]. Create
// one with [Keeper.Source].
type Source struct {
	keeper   *Keeper
	config   SourceConfig
	handlers map[string]HandlerFunc

	slots      chan struct{} // Holds one value per request being handled.
	largeSlots chan struct{} // Holds one value per body over smallBodyBytes.
	hugeSlots  chan struct{} // Holds one value per body over hugeBodyBytes.
	unhandled  *typeSet      // Event types that were already warned about.
}

// typeSet remembers a limited number of event types.
type typeSet struct {
	mu   sync.Mutex
	seen map[string]bool
}

const maxTypeSet = 100

// add reports whether the type is new. It is false once the set is full: some
// types come from unsigned headers, so nobody may use them to fill memory or
// logs.
func (t *typeSet) add(eventType string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seen[eventType] || len(t.seen) >= maxTypeSet {
		return false
	}
	if t.seen == nil {
		t.seen = make(map[string]bool)
	}
	t.seen[eventType] = true
	return true
}

// Handle registers the handler for an event type. Register every handler
// before serving requests. Like [http.ServeMux.Handle], it panics if the type
// is empty, the handler is nil or the type already has a handler.
//
// Verified events with no handler get a 200 response and are ignored. The first
// one of each type is logged as a warning, in case the type is misspelled here.
func (s *Source) Handle(eventType string, handler HandlerFunc) {
	if err := checkValue(eventType); err != nil {
		panic(fmt.Sprintf("hookeep: event type %q: %v", eventType, err))
	}
	if handler == nil {
		panic(fmt.Sprintf("hookeep: nil handler for event type %q", eventType))
	}
	if s.handlers[eventType] != nil {
		panic(fmt.Sprintf("hookeep: event type %q already has a handler", eventType))
	}
	s.handlers[eventType] = handler
}

// ServeHTTP receives one webhook.
func (s *Source) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	outcome, eventType, reply := s.receive(w, r)
	status := outcome.status()
	switch status {
	case http.StatusOK:
		status = reply.write(w)
	case http.StatusMethodNotAllowed:
		allow := http.MethodPost
		if s.config.Setup.Get != nil {
			allow = "GET, POST"
		}
		w.Header().Set("Allow", allow)
		fallthrough
	default:
		http.Error(w, http.StatusText(status), status)
	}
	if s.keeper.observe != nil {
		s.observe(r.Context(), Result{s.config.Name, eventType, outcome, status, time.Since(start)})
	}
}

// observe reports a result. A fault in someone's metrics must not affect the
// webhook, which has already been handled.
func (s *Source) observe(ctx context.Context, result Result) {
	defer func() {
		if recover() != nil {
			s.keeper.logger.LogAttrs(ctx, slog.LevelError, "hookeep: recovered from a panic in Observe",
				slog.String("source", s.config.Name), slog.Any("stack", callers()))
		}
	}()
	s.keeper.observe(ctx, result)
}

// write sends a reply, or an empty 200 response if r is nil. It returns the
// status.
func (r *Reply) write(w http.ResponseWriter) int {
	if r == nil {
		w.WriteHeader(http.StatusOK)
		return http.StatusOK
	}
	if len(r.Body) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return http.StatusNoContent
	}
	contentType := r.ContentType
	if contentType == "" {
		contentType = "text/plain; charset=utf-8"
	}
	// Replies often repeat text from the request. Without this, a browser could
	// be tricked into treating that text as a page.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(r.Body)
	return http.StatusOK
}

// receive handles a request. It returns the outcome, the event type if there is
// a handler for it, and a reply if it was a setup request. The order of the
// steps matters: nothing may use the body before it has been verified.
func (s *Source) receive(w http.ResponseWriter, r *http.Request) (outcome Outcome, eventType string, reply *Reply) {
	log := func(level slog.Level, message string, attrs ...slog.Attr) {
		attrs = append([]slog.Attr{slog.String("source", s.config.Name)}, attrs...)
		s.keeper.logger.LogAttrs(r.Context(), level, "hookeep: "+message, attrs...)
	}
	defer func() {
		if recover() != nil { // The value may hold payload data, so don't log it.
			log(slog.LevelError, "recovered from a panic", slog.Any("stack", callers()))
			outcome, reply = Panicked, nil
		}
	}()

	if r.Method == http.MethodGet && s.config.Setup.Get != nil {
		if !acquire(s.slots) {
			log(slog.LevelWarn, "rejected a setup request: too many at once")
			return Overloaded, "", nil
		}
		defer release(s.slots)
		reply, err := s.config.Setup.Get(r.Context(), Request{URL: r.URL, Header: r.Header})
		if err != nil {
			log(slog.LevelWarn, "rejected a setup request")
			return Unverified, "", nil
		}
		log(slog.LevelInfo, "answered a setup request")
		return SetupAnswered, "", &reply
	}
	if r.Method != http.MethodPost {
		return MethodNotAllowed, "", nil
	}

	// Anyone can send a request, so nothing here may let a slow or unverified
	// client stop other webhooks. Small bodies are read without a limit, since
	// a waiting client then costs little more than its connection.
	bodyWasRead := s.limitReadTime(w, r)
	limited := http.MaxBytesReader(w, r.Body, s.config.MaxBodyBytes)
	size := int64(smallBodyBytes)
	body, err := readUpTo(size, nil, limited)
	for _, next := range []struct {
		slots chan struct{}
		size  int64
	}{{s.largeSlots, hugeBodyBytes}, {s.hugeSlots, math.MaxInt64}} {
		if err != nil || int64(len(body)) < size {
			break // Failed, or finished.
		}
		if !acquire(next.slots) {
			log(slog.LevelWarn, "rejected a webhook: too many large bodies at once")
			return Overloaded, "", nil
		}
		defer release(next.slots)
		size = next.size
		body, err = readUpTo(size, body, limited)
	}
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			log(slog.LevelWarn, "rejected a webhook: body is too large")
			return TooLarge, "", nil
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			log(slog.LevelWarn, "rejected a webhook: body was sent too slowly")
			return Unreadable, "", nil
		}
		log(slog.LevelWarn, "rejected a webhook: body could not be read")
		return Unreadable, "", nil
	}
	bodyWasRead()

	if !acquire(s.slots) {
		log(slog.LevelWarn, "rejected a webhook: too many at once")
		return Overloaded, "", nil
	}
	defer release(s.slots)
	request := Request{URL: r.URL, Header: r.Header, Body: body}

	if err := s.config.Verifier.Verify(r.Context(), request); err != nil {
		log(slog.LevelWarn, "rejected a webhook: verification failed", reason(err))
		return Unverified, "", nil
	}

	if s.config.Setup.Post != nil {
		reply, ok, err := s.config.Setup.Post(r.Context(), request)
		if err != nil {
			log(slog.LevelError, "rejected a setup request: can't answer it")
			return Unreadable, "", nil
		}
		if ok {
			log(slog.LevelInfo, "answered a setup request")
			return SetupAnswered, "", &reply
		}
	}

	name, err := extract(s.config.Type, request)
	if err != nil {
		log(slog.LevelError, "rejected a webhook: can't read the event type", reason(err))
		return Unreadable, "", nil
	}
	handler := s.handlers[name]
	if handler == nil {
		level := slog.LevelDebug
		if s.unhandled.add(name) {
			level = slog.LevelWarn
		}
		log(level, "ignored an event with no handler", slog.String("type", name))
		return Ignored, "", nil
	}
	eventType = name // From here on, a panic is reported with the type.
	// Read the key only when it is needed. Events nobody handles may have a
	// different shape, and rejecting them would make the provider resend them.
	key, err := extract(s.config.Key, request)
	if err != nil {
		log(slog.LevelError, "rejected a webhook: can't read the event key",
			slog.String("type", eventType), reason(err))
		return Unreadable, eventType, nil
	}

	event := Event{
		Source:     s.config.Name,
		Type:       eventType,
		Key:        key,
		Payload:    body,
		Header:     s.keptHeaders(r.Header),
		ReceivedAt: time.Now(),
	}
	if err := handler(r.Context(), event); err != nil {
		if IsPermanent(err) {
			log(slog.LevelError, "handler failed permanently", slog.Any("event", event))
			return HandlerGaveUp, eventType, nil
		}
		log(slog.LevelError, "handler failed", slog.Any("event", event))
		return HandlerFailed, eventType, nil
	}
	return Handled, eventType, nil
}

// limitReadTime disconnects the client if it takes too long to send the body.
// Call the function it returns once the whole body has been read. If the
// request is rejected before that, the limit stays, because net/http may still
// read what is left.
func (s *Source) limitReadTime(w http.ResponseWriter, r *http.Request) (bodyWasRead func()) {
	server, _ := r.Context().Value(http.ServerContextKey).(*http.Server)
	if server != nil && server.ReadTimeout > 0 && server.ReadTimeout <= s.keeper.readTimeout {
		return func() {} // Already stricter, and setting ours would replace it.
	}
	control := http.NewResponseController(w)
	if err := control.SetReadDeadline(time.Now().Add(s.keeper.readTimeout)); err != nil {
		// Without a server, as in tests, there is no connection to limit.
		if server != nil && server.ReadTimeout <= 0 {
			s.keeper.warnNoTimeout.Do(func() {
				s.keeper.logger.LogAttrs(r.Context(), slog.LevelWarn,
					"hookeep: can't disconnect slow clients, because middleware hides the connection: set ReadTimeout on your http.Server",
					slog.String("source", s.config.Name))
			})
		}
		return func() {}
	}
	// An expired limit would stop net/http from noticing that the provider has
	// disconnected, which is what cancels the handler's context.
	return func() { _ = control.SetReadDeadline(time.Time{}) }
}

// readUpTo adds to body from r until it has size bytes or r ends.
func readUpTo(size int64, body []byte, r io.Reader) ([]byte, error) {
	rest, err := io.ReadAll(io.LimitReader(r, size-int64(len(body))))
	if body == nil {
		return rest, err
	}
	return append(body, rest...), err
}

// keptHeaders copies the headers that the source is set up to pass on.
func (s *Source) keptHeaders(from http.Header) http.Header {
	kept := http.Header{}
	for _, name := range s.config.KeepHeaders {
		if values := from.Values(name); len(values) > 0 {
			kept[http.CanonicalHeaderKey(name)] = slices.Clone(values)
		}
	}
	return kept
}

// acquire takes a place in a limit, or reports false if it is full.
func acquire(slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func release(slots chan struct{}) { <-slots }

// reason describes why a request was rejected. Errors from custom code may
// contain request data, so their text is left out.
func reason(err error) slog.Attr {
	if f, ok := errors.AsType[failure](err); ok {
		return slog.String("reason", string(f))
	}
	return slog.String("reason", "error from custom code")
}

// callers lists the functions that led to a panic. Unlike a normal stack
// trace, it has no argument values. Call it from the deferred function.
func callers() []string {
	pcs := make([]uintptr, 32)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(3, pcs)])
	var stack []string
	for {
		frame, more := frames.Next()
		stack = append(stack, fmt.Sprintf("%s %s:%d", frame.Function, frame.File, frame.Line))
		if !more {
			return stack
		}
	}
}
