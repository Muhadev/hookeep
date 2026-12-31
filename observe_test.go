package hookeep

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestObserve(t *testing.T) {
	succeed := func(context.Context, Event) error { return nil }
	fail := func(err error) HandlerFunc { return func(context.Context, Event) error { return err } }
	post := func(body string) io.Reader { return strings.NewReader(body) }
	tests := []struct {
		name    string
		method  string // POST if empty.
		secret  string // The right one if empty.
		body    io.Reader
		handler HandlerFunc
		busy    bool
		want    Result
	}{
		{name: "handled", body: post(goodBody), want: Result{Type: "paid", Outcome: Handled, Status: 200}},
		// Made-up types would each become a new time series.
		{name: "ignored", body: post(`{"type":"` + marker + `"}`), want: Result{Outcome: Ignored, Status: 200}},
		{name: "failed", body: post(goodBody), handler: fail(errors.New(marker)), want: Result{Type: "paid", Outcome: HandlerFailed, Status: 500}},
		{name: "gave up", body: post(goodBody), handler: fail(Permanent(errors.New(marker))), want: Result{Type: "paid", Outcome: HandlerGaveUp, Status: 200}},
		{name: "panicked", body: post(goodBody), handler: func(context.Context, Event) error { panic(marker) }, want: Result{Type: "paid", Outcome: Panicked, Status: 500}},
		{name: "unverified", secret: "wrong", body: post(goodBody), want: Result{Outcome: Unverified, Status: 401}},
		{name: "no type", body: post(`{}`), want: Result{Outcome: Unreadable, Status: 400}},
		{name: "no key", body: post(`{"type":"paid"}`), want: Result{Type: "paid", Outcome: Unreadable, Status: 400}},
		{name: "broken body", body: brokenBody{}, want: Result{Outcome: Unreadable, Status: 400}},
		{name: "too large", body: post(strings.Repeat("x", 2000)), want: Result{Outcome: TooLarge, Status: 413}},
		{name: "overloaded", body: post(goodBody), busy: true, want: Result{Outcome: Overloaded, Status: 503}},
		{name: "wrong method", method: "PUT", body: post(goodBody), want: Result{Outcome: MethodNotAllowed, Status: 405}},
		{name: "setup", method: "GET", want: Result{Outcome: SetupAnswered, Status: 204}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []Result
			if tt.handler == nil {
				tt.handler = succeed
			}
			ts := newTestSource(t, Config{MaxBodyBytes: 1000, MaxConcurrent: 1,
				Observe: func(_ context.Context, r Result) { got = append(got, r) }}, tt.handler)
			if tt.method == "GET" {
				ts.config.Setup.Get = func(context.Context, Request) (Reply, error) { return Reply{}, nil }
			}
			if tt.busy {
				ts.keeper.slots <- struct{}{}
			}
			if tt.method == "" {
				tt.method = http.MethodPost
			}
			if tt.secret == "" {
				tt.secret = "s3cret"
			}
			w := send(ts, tt.method, tt.secret, tt.body)
			if len(got) != 1 {
				t.Fatalf("Observe was called %d times", len(got))
			}
			if text := fmt.Sprintf("%#v", got[0]); strings.Contains(text, marker) || strings.Contains(text, "s3cret") {
				t.Errorf("the result holds private data: %s", text)
			}
			tt.want.Source, tt.want.Duration = "test", got[0].Duration
			if got[0] != tt.want || w.Code != tt.want.Status {
				t.Errorf("status = %d, result = %+v, want %+v", w.Code, got[0], tt.want)
			}
		})
	}
}

func TestObserveDuration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got Result
		ts := newTestSource(t, Config{Observe: func(_ context.Context, r Result) { got = r }},
			func(context.Context, Event) error { time.Sleep(3 * time.Second); return nil })
		send(ts, http.MethodPost, "s3cret", strings.NewReader(goodBody))
		if got.Duration != 3*time.Second {
			t.Errorf("duration = %v, want 3s", got.Duration)
		}
	})
}

// Broken metrics must not make the provider resend an event that was handled,
// or use up the concurrency limit.
func TestObservePanics(t *testing.T) {
	ts := newTestSource(t, Config{MaxConcurrent: 1, Observe: func(context.Context, Result) { panic(marker) }},
		func(context.Context, Event) error { return nil })
	for range 2 {
		if w := send(ts, http.MethodPost, "s3cret", strings.NewReader(goodBody)); w.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", w.Code)
		}
	}
	if logs := ts.logs.String(); !strings.Contains(logs, "panic in Observe") || strings.Contains(logs, marker) {
		t.Errorf("logs = %s", logs)
	}
}
