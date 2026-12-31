package hookeep

import (
	"cmp"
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

// Source receives webhooks from one provider. It is an [http.Handler].
type Source struct {
	keeper   *Keeper
	config   SourceConfig
	handlers map[string]HandlerFunc

	slots      chan struct{}
	largeSlots chan struct{} // For bodies over smallBodyBytes.
	hugeSlots  chan struct{} // For bodies over hugeBodyBytes.
	unhandled  *typeSet      // Types already warned about.
}

// typeSet remembers event types, up to maxTypeSet.
type typeSet struct {
	mu   sync.Mutex
	seen map[string]bool
}

const maxTypeSet = 100

// add reports whether the type is new and was added.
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

// Handle registers the handler for an event type. Call it before serving
// requests. It panics if the type is empty or already has a handler.
//
// Events with no handler get a 200 and are ignored.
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

func (s *Source) observe(ctx context.Context, result Result) {
	defer func() {
		if recover() != nil {
			s.keeper.logger.LogAttrs(ctx, slog.LevelError, "hookeep: recovered from a panic in Observe",
				slog.String("source", s.config.Name), slog.Any("stack", callers()))
		}
	}()
	s.keeper.observe(ctx, result)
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

// receive handles a request. Nothing may use the body before it is verified.
func (s *Source) receive(w http.ResponseWriter, r *http.Request) (outcome Outcome, eventType string, reply *Reply) {
	log := func(level slog.Level, message string, attrs ...slog.Attr) {
		attrs = append([]slog.Attr{slog.String("source", s.config.Name)}, attrs...)
		s.keeper.logger.LogAttrs(r.Context(), level, "hookeep: "+message, attrs...)
	}
	defer func() {
		if recover() != nil { // Don't log the value: it may hold payload data.
			log(slog.LevelError, "recovered from a panic", slog.Any("stack", callers()))
			outcome, reply = Panicked, nil
		}
	}()

	// This must come first: net/http may read the rest of the body before replying.
	s.limitReadTime(w, r)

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

	tooLarge := func() (Outcome, string, *Reply) {
		log(slog.LevelWarn, "rejected a webhook: body is too large")
		return TooLarge, "", nil
	}

	if r.ContentLength > s.config.MaxBodyBytes {
		return tooLarge()
	}
	limited := http.MaxBytesReader(w, r.Body, s.config.MaxBodyBytes)
	size := int64(smallBodyBytes)
	body, err := readUpTo(size, nil, limited)
	for _, next := range []struct {
		slots chan struct{}
		size  int64
	}{{s.largeSlots, hugeBodyBytes}, {s.hugeSlots, math.MaxInt64}} {
		if err != nil || int64(len(body)) < size {
			break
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
			return tooLarge()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			log(slog.LevelWarn, "rejected a webhook: body was sent too slowly")
			return Unreadable, "", nil
		}
		log(slog.LevelWarn, "rejected a webhook: body could not be read")
		return Unreadable, "", nil
	}

	if !acquire(s.slots) {
		log(slog.LevelWarn, "rejected a webhook: too many at once")
		return Overloaded, "", nil
	}
	defer release(s.slots)
	request := Request{URL: r.URL, Header: r.Header, Body: body}

	if err := s.config.Verifier.Verify(r.Context(), request); err != nil {
		message := "rejected a webhook: verification failed"
		if len(body) == 0 {
			message += ", and the body is empty: check that no middleware reads it first"
		}
		log(slog.LevelWarn, message, reasonFor(err))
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
		log(slog.LevelError, "rejected a webhook: can't read the event type", reasonFor(err))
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
	eventType = name
	// Read the key only for handled events: others may have a different shape.
	key, err := extract(s.config.Key, request)
	if err != nil {
		log(slog.LevelError, "rejected a webhook: can't read the event key",
			slog.String("type", eventType), reasonFor(err))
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

// limitReadTime disconnects clients that send the body too slowly. net/http lifts
// the limit once the body has been read.
func (s *Source) limitReadTime(w http.ResponseWriter, r *http.Request) {
	server, _ := r.Context().Value(http.ServerContextKey).(*http.Server)
	if server != nil && server.ReadTimeout > 0 && server.ReadTimeout <= s.keeper.readTimeout {
		return // Ours would replace the stricter limit.
	}
	err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(s.keeper.readTimeout))
	// There is no server in tests.
	if err != nil && server != nil && server.ReadTimeout <= 0 {
		s.keeper.warnNoTimeout.Do(func() {
			s.keeper.logger.LogAttrs(r.Context(), slog.LevelWarn,
				"hookeep: can't disconnect slow clients, because middleware hides the connection: set ReadTimeout on your http.Server",
				slog.String("source", s.config.Name))
		})
	}
}

// readUpTo extends body from r to at most size bytes.
func readUpTo(size int64, body []byte, r io.Reader) ([]byte, error) {
	rest, err := io.ReadAll(io.LimitReader(r, size-int64(len(body))))
	if body == nil {
		return rest, err
	}
	return append(body, rest...), err
}

func (s *Source) keptHeaders(from http.Header) http.Header {
	kept := http.Header{}
	for _, name := range s.config.KeepHeaders {
		if values := from.Values(name); len(values) > 0 {
			kept[http.CanonicalHeaderKey(name)] = slices.Clone(values)
		}
	}
	return kept
}

// acquire takes a slot, or returns false if none is free.
func acquire(slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func release(slots chan struct{}) { <-slots }

// reasonFor hides the text of errors from custom code, which may hold request
// data.
func reasonFor(err error) slog.Attr {
	if f, ok := errors.AsType[failure](err); ok {
		return slog.String("reason", string(f))
	}
	return slog.String("reason", "error from custom code")
}

const maxStackFrames = 32

// callers lists the functions that led to a panic, without argument values. Call
// it from the deferred function.
func callers() []string {
	pcs := make([]uintptr, maxStackFrames)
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
