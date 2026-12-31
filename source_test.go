package hookeep

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const goodBody = `{"type":"paid","id":"evt_1"}`

// testSource accepts requests with the header "X-Secret: s3cret" and records
// the order in which its parts run.
type testSource struct {
	*Source
	logs  bytes.Buffer
	steps []string
}

func newTestSource(t *testing.T, config Config, handler HandlerFunc) *testSource {
	t.Helper()
	ts := &testSource{}
	config.Logger = slog.New(slog.NewTextHandler(&ts.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	keeper, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	record := func(name string, e Extractor) Extractor {
		return ExtractorFunc(func(r Request) (string, error) {
			ts.steps = append(ts.steps, name)
			return e.Extract(r)
		})
	}
	ts.Source, err = keeper.Source(SourceConfig{
		Name: "test",
		Verifier: VerifierFunc(func(ctx context.Context, r Request) error {
			ts.steps = append(ts.steps, "verify")
			return SharedSecret{Header: "X-Secret", Secrets: NewSecrets("s3cret")}.Verify(ctx, r)
		}),
		Type: record("type", FromJSON("type")),
		Key:  record("key", FromJSON("id")),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts.Handle("paid", func(ctx context.Context, e Event) error {
		ts.steps = append(ts.steps, "handle")
		return handler(ctx, e)
	})
	return ts
}

func send(h http.Handler, method, secret string, body io.Reader) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/", body)
	r.Header.Set("X-Secret", secret)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

type brokenBody struct{}

func (brokenBody) Read([]byte) (int, error) { return 0, errors.New(marker) }

func TestResponses(t *testing.T) {
	succeed := func(context.Context, Event) error { return nil }
	tests := []struct {
		name    string
		method  string // POST if empty.
		secret  string // Correct if empty.
		body    io.Reader
		handler HandlerFunc
		status  int
		steps   string
	}{
		{name: "handled", status: 200, steps: "verify type key handle"},
		{name: "no handler", body: strings.NewReader(`{"type":"other"}`), status: 200, steps: "verify type"},
		{name: "permanent failure", handler: func(context.Context, Event) error { return Permanent(errors.New(marker)) },
			status: 200, steps: "verify type key handle"},
		{name: "no type", body: strings.NewReader(`{"id":"` + marker + `"}`), status: 400, steps: "verify type"},
		{name: "no key", body: strings.NewReader(`{"type":"paid","x":"` + marker + `"}`), status: 400, steps: "verify type key"},
		{name: "broken body", body: brokenBody{}, status: 400},
		{name: "bad signature", secret: marker, status: 401, steps: "verify"},
		{name: "GET", method: "GET", status: 405},
		{name: "too large", body: strings.NewReader(strings.Repeat(marker, 100)), status: 413},
		{name: "handler fails", handler: func(context.Context, Event) error { return errors.New(marker) },
			status: 500, steps: "verify type key handle"},
		{name: "handler panics", handler: func(context.Context, Event) error { panic(marker) },
			status: 500, steps: "verify type key handle"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.handler == nil {
				tt.handler = succeed
			}
			if tt.method == "" {
				tt.method = http.MethodPost
			}
			if tt.secret == "" {
				tt.secret = "s3cret"
			}
			if tt.body == nil {
				tt.body = strings.NewReader(goodBody)
			}
			ts := newTestSource(t, Config{MaxBodyBytes: 100}, tt.handler)
			w := send(ts, tt.method, tt.secret, tt.body)

			if w.Code != tt.status {
				t.Errorf("status = %d, want %d", w.Code, tt.status)
			}
			if got := strings.Join(ts.steps, " "); got != tt.steps {
				t.Errorf("steps = %q, want %q", got, tt.steps)
			}
			if allow := w.Header().Get("Allow"); (allow == "POST") != (tt.status == 405) {
				t.Errorf("Allow = %q", allow)
			}
			if out := ts.logs.String() + w.Body.String(); strings.Contains(out, marker) || strings.Contains(out, "s3cret") {
				t.Errorf("a secret, payload or error leaked:\n%s", out)
			}
			if tt.status != 200 && tt.status != 405 && ts.logs.Len() == 0 {
				t.Error("nothing was logged")
			}
			if len(ts.keeper.slots) != 0 || len(ts.keeper.largeSlots) != 0 {
				t.Error("the request kept its place in the concurrency limit")
			}
		})
	}
}

func TestBodyLimitIsInclusive(t *testing.T) {
	ts := newTestSource(t, Config{MaxBodyBytes: int64(len(goodBody))}, func(context.Context, Event) error { return nil })
	if w := send(ts, "POST", "s3cret", strings.NewReader(goodBody)); w.Code != 200 {
		t.Errorf("body at the limit: status = %d", w.Code)
	}
	if w := send(ts, "POST", "s3cret", strings.NewReader(goodBody+" ")); w.Code != 413 {
		t.Errorf("body over the limit: status = %d", w.Code)
	}
}

func TestHandlerReceivesEvent(t *testing.T) {
	var got Event
	ts := newTestSource(t, Config{}, func(_ context.Context, e Event) error { got = e; return nil })
	send(ts, "POST", "s3cret", strings.NewReader(goodBody))
	if got.Source != "test" || got.Type != "paid" || got.Key != "evt_1" || string(got.Payload) != goodBody || got.ReceivedAt.IsZero() {
		t.Errorf("got %v with payload %q", got, got.Payload)
	}
}

func TestPanicLogShowsWhere(t *testing.T) {
	ts := newTestSource(t, Config{}, func(context.Context, Event) error { panic(marker) })
	send(ts, "POST", "s3cret", strings.NewReader(goodBody))
	if !strings.Contains(ts.logs.String(), "source_test.go:") {
		t.Errorf("the log doesn't name the file that panicked:\n%s", &ts.logs)
	}
}

func TestConcurrencyLimit(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	ts := newTestSource(t, Config{MaxConcurrent: 1}, func(context.Context, Event) error {
		started <- struct{}{}
		<-release
		return nil
	})
	first := make(chan int)
	go func() { first <- send(ts, "POST", "s3cret", strings.NewReader(goodBody)).Code }()
	<-started
	if w := send(ts, "POST", "s3cret", strings.NewReader(goodBody)); w.Code != 503 {
		t.Errorf("status over the limit = %d, want 503", w.Code)
	}
	close(release)
	if code := <-first; code != 200 {
		t.Errorf("first request: status = %d, want 200", code)
	}
}

func TestConfigErrors(t *testing.T) {
	for _, config := range []Config{{MaxBodyBytes: -1}, {MaxConcurrent: -1}} {
		if _, err := New(config); err == nil {
			t.Errorf("New(%+v) gave no error", config)
		}
	}

	secrets := NewSecrets("s3cret")
	hmac := HMAC{Header: "X-Sig", Algorithm: SHA256, Encoding: Hex, Secrets: secrets}
	tests := map[string]func(*SourceConfig){
		"no name":             func(c *SourceConfig) { c.Name = "" },
		"no verifier":         func(c *SourceConfig) { c.Verifier = nil },
		"nil verifier func":   func(c *SourceConfig) { c.Verifier = VerifierFunc(nil) },
		"empty secret":        func(c *SourceConfig) { hmac := hmac; hmac.Secrets = NewSecrets(""); c.Verifier = hmac },
		"blank secret":        func(c *SourceConfig) { hmac := hmac; hmac.Secrets = NewSecrets(" \n"); c.Verifier = hmac },
		"second secret empty": func(c *SourceConfig) { hmac := hmac; hmac.Secrets = NewSecrets("a", ""); c.Verifier = hmac },
		"no secrets":          func(c *SourceConfig) { hmac := hmac; hmac.Secrets = Secrets{}; c.Verifier = hmac },
		"no algorithm":        func(c *SourceConfig) { hmac := hmac; hmac.Algorithm = 0; c.Verifier = hmac },
		"no encoding":         func(c *SourceConfig) { hmac := hmac; hmac.Encoding = 0; c.Verifier = hmac },
		"no header":           func(c *SourceConfig) { hmac := hmac; hmac.Header = ""; c.Verifier = &hmac },
		"timestamped, empty":  func(c *SourceConfig) { c.Verifier = TimestampedHMAC{} },
		"negative tolerance": func(c *SourceConfig) {
			c.Verifier = TimestampedHMAC{Header: "X-Sig", Algorithm: SHA256, Secrets: secrets, Tolerance: -1}
		},
		"timestamp without header": func(c *SourceConfig) {
			hmac := hmac
			hmac.Timestamp = Timestamp{Format: "{timestamp}"}
			c.Verifier = hmac
		},
		// The timestamp would be checked but not signed.
		"timestamp not signed": func(c *SourceConfig) { hmac := hmac; hmac.Timestamp = Timestamp{Header: "X-Time"}; c.Verifier = hmac },
		"timestamp tolerance": func(c *SourceConfig) {
			hmac := hmac
			hmac.Timestamp = Timestamp{Header: "X-Time", Format: "{timestamp}", Tolerance: -1}
			c.Verifier = hmac
		},
		"standard webhooks, empty": func(c *SourceConfig) { c.Verifier = StandardWebhooks{} },
		"URL secret, empty":        func(c *SourceConfig) { c.Verifier = URLSecret{} },
		"URL secret, short":        func(c *SourceConfig) { c.Verifier = URLSecret{Secrets: NewSecrets(strings.Repeat("a", 31))} },
		"URL secret, slash":        func(c *SourceConfig) { c.Verifier = URLSecret{Secrets: NewSecrets(strings.Repeat("a/", 20))} },
		"ed25519, no keys":         func(c *SourceConfig) { c.Verifier = Ed25519{Header: "X-Sig"} },
		"ed25519, bad key":         func(c *SourceConfig) { c.Verifier = Ed25519{Header: "X-Sig", PublicKeys: []string{"abcd"}} },
		"shared secret, empty":     func(c *SourceConfig) { c.Verifier = SharedSecret{} },
		"no type":                  func(c *SourceConfig) { c.Type = nil },
		"no key":                   func(c *SourceConfig) { c.Key = nil },
		"nil extractor func":       func(c *SourceConfig) { c.Key = ExtractorFunc(nil) },
		"no JSON path":             func(c *SourceConfig) { c.Key = FromJSON() },
		"no header name":           func(c *SourceConfig) { c.Key = FromHeader("") },
		"empty join":               func(c *SourceConfig) { c.Key = Join() },
		"join with nil":            func(c *SourceConfig) { c.Key = Join(FromJSON("id"), nil) },
	}
	keeper, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	good := SourceConfig{Name: "test", Verifier: hmac, Type: FromJSON("type"), Key: FromJSON("id")}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			config := good
			change(&config)
			if _, err := keeper.Source(config); err == nil {
				t.Error("no error")
			} else if strings.Contains(err.Error(), "s3cret") {
				t.Errorf("error leaks the secret: %v", err)
			}
		})
	}
	if _, err := keeper.Source(good); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	if _, err := keeper.Source(good); err == nil {
		t.Error("no error for a repeated name")
	}
}

func TestHandlePanicsOnMistakes(t *testing.T) {
	handler := func(context.Context, Event) error { return nil }
	ts := newTestSource(t, Config{}, handler)
	for name, call := range map[string]func(){
		"empty type": func() { ts.Handle("", handler) },
		"nil":        func() { ts.Handle("new", nil) },
		"repeated":   func() { ts.Handle("paid", handler) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			call()
		})
	}
}

func TestCustomErrorTextIsNotLogged(t *testing.T) {
	accept := VerifierFunc(func(context.Context, Request) error { return nil })
	reject := VerifierFunc(func(context.Context, Request) error { return errors.New(marker) })
	broken := ExtractorFunc(func(Request) (string, error) { return marker, errors.New(marker) })
	for name, tt := range map[string]struct {
		config SourceConfig
		status int
	}{
		"verifier": {SourceConfig{Name: "a", Verifier: reject, Type: constant("paid"), Key: constant("k")}, 401},
		"type":     {SourceConfig{Name: "a", Verifier: accept, Type: broken, Key: constant("k")}, 400},
		"key":      {SourceConfig{Name: "a", Verifier: accept, Type: constant("paid"), Key: Join(broken)}, 400},
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			keeper, err := New(Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			if err != nil {
				t.Fatal(err)
			}
			source, err := keeper.Source(tt.config)
			if err != nil {
				t.Fatal(err)
			}
			source.Handle("paid", func(context.Context, Event) error { t.Error("handler ran"); return nil })
			w := send(source, "POST", "", strings.NewReader(goodBody))
			if w.Code != tt.status {
				t.Errorf("status = %d, want %d", w.Code, tt.status)
			}
			if out := logs.String() + w.Body.String(); logs.Len() == 0 || strings.Contains(out, marker) {
				t.Errorf("want a log without the error's text, got:\n%s", out)
			}
		})
	}
}

func TestSetup(t *testing.T) {
	setup := Setup{
		Get: func(_ context.Context, r Request) (Reply, error) {
			switch r.URL.Query().Get("token") {
			case "good":
				return Reply{Body: []byte("hello")}, nil
			case "panic":
				panic(marker)
			}
			return Reply{Body: []byte(marker)}, errors.New(marker)
		},
		Post: func(_ context.Context, r Request) (Reply, bool, error) {
			switch string(r.Body) {
			case "setup":
				return Reply{}, true, nil
			case "broken":
				return Reply{Body: []byte(marker)}, false, errors.New(marker)
			}
			return Reply{}, false, nil
		},
	}
	tests := []struct {
		name, method, target, secret, body string
		status                             int
		steps, reply                       string
	}{
		{name: "GET", method: "GET", target: "/?token=good", status: 200, reply: "hello"},
		{name: "GET refused", method: "GET", target: "/?token=bad", status: 401},
		{name: "GET panics", method: "GET", target: "/?token=panic", status: 500},
		{name: "HEAD", method: "HEAD", target: "/?token=good", status: 405},
		{name: "POST", method: "POST", secret: "s3cret", body: "setup", status: 204, steps: "verify"},
		{name: "POST not verified", method: "POST", secret: "wrong", body: "setup", status: 401, steps: "verify"},
		{name: "POST fails", method: "POST", secret: "s3cret", body: "broken", status: 400, steps: "verify"},
		{name: "ordinary event", method: "POST", secret: "s3cret", body: goodBody, status: 200, steps: "verify type key handle"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := newTestSource(t, Config{}, func(context.Context, Event) error { return nil })
			ts.config.Setup = setup
			if tt.target == "" {
				tt.target = "/"
			}
			r := httptest.NewRequest(tt.method, tt.target, strings.NewReader(tt.body))
			r.Header.Set("X-Secret", tt.secret)
			w := httptest.NewRecorder()
			ts.ServeHTTP(w, r)
			if w.Code != tt.status || strings.Join(ts.steps, " ") != tt.steps {
				t.Errorf("status = %d, steps = %q, want %d, %q", w.Code, ts.steps, tt.status, tt.steps)
			}
			if tt.reply != "" && w.Body.String() != tt.reply {
				t.Errorf("reply = %q, want %q", w.Body, tt.reply)
			}
			if allow := w.Header().Get("Allow"); tt.status == 405 && allow != "GET, POST" {
				t.Errorf("Allow = %q", allow)
			}
			if out := ts.logs.String() + w.Body.String(); strings.Contains(out, marker) || strings.Contains(out, "s3cret") {
				t.Errorf("a secret, payload or error leaked:\n%s", out)
			}
			if len(ts.keeper.slots) != 0 {
				t.Error("the request kept its place in the concurrency limit")
			}
		})
	}
}

func TestSetupCountsTowardsLimit(t *testing.T) {
	ts := newTestSource(t, Config{MaxConcurrent: 1}, func(context.Context, Event) error { return nil })
	ts.config.Setup.Get = func(context.Context, Request) (Reply, error) { return Reply{}, nil }
	ts.keeper.slots <- struct{}{}
	if w := send(ts, "GET", "", nil); w.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", w.Code)
	}
}
