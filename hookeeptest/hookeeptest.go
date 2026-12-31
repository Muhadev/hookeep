// Package hookeeptest checks a webhook source against sample webhooks.
package hookeeptest

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/muhadev/hookeep"
)

// Sample is a webhook to check, usually one recorded from the provider's test
// mode. Remove personal data and use a secret you have since replaced before
// committing one.
type Sample struct {
	// Name labels the sample in test output.
	Name string

	// Path is the URL path of the request. It is only needed for
	// [hookeep.URLSecret]. The default is "/".
	Path string

	Header http.Header

	// Body is the raw body. It must match what the provider sent byte for
	// byte, or the signature won't match.
	Body []byte

	// SentAt is when the provider signed the request. The sample is checked as
	// if it were that time, so recorded webhooks don't expire. It is only
	// needed for signatures that include a timestamp.
	SentAt time.Time
}

// Check sends each sample through a source with the given configuration, and
// logs its type and key. The test fails if:
//
//   - a sample is rejected
//   - samples with different bodies share a key, because your app would treat
//     the second event as a duplicate and drop it
//   - samples with the same body have different keys, because your app would
//     process an event again each time the provider resends it
//
// Include samples of every event type you handle, two events of the same type,
// and a resent copy of one event if you can. Each sample runs in a
// [testing/synctest] bubble, so custom verifiers can't use the network.
func Check(t *testing.T, config hookeep.SourceConfig, samples ...Sample) {
	t.Helper()
	if len(samples) == 0 {
		t.Fatal("hookeeptest: no samples")
	}
	for _, problem := range check(t, config, samples) {
		t.Error("hookeeptest: " + problem)
	}
}

type accepted struct {
	name  string
	event hookeep.Event
}

func check(t *testing.T, config hookeep.SourceConfig, samples []Sample) (problems []string) {
	t.Helper()
	var events []accepted
	for i, sample := range samples {
		if sample.Name == "" {
			sample.Name = fmt.Sprintf("sample %d", i+1)
		}
		event, err := receive(t, config, sample)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", sample.Name, err))
			continue
		}
		t.Logf("%s: type %q, key %q", sample.Name, event.Type, event.Key)

		for _, other := range events {
			sameKey := event.Key == other.event.Key
			sameBody := bytes.Equal(event.Payload, other.event.Payload)
			switch {
			case sameKey && !sameBody:
				problems = append(problems, fmt.Sprintf("%s and %s are different but share the key %q",
					other.name, sample.Name, event.Key))
			case !sameKey && sameBody:
				problems = append(problems, fmt.Sprintf("%s and %s are the same but have the keys %q and %q",
					other.name, sample.Name, other.event.Key, event.Key))
			}
		}
		events = append(events, accepted{sample.Name, event})
	}
	return problems
}

// receive runs a sample through a real source, so it is treated exactly as a
// request to the app would be.
func receive(t *testing.T, config hookeep.SourceConfig, sample Sample) (event hookeep.Event, err error) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		if !sample.SentAt.IsZero() {
			wait := time.Until(sample.SentAt)
			if wait < 0 {
				err = fmt.Errorf("SentAt is before %d", time.Now().UTC().Year())
				return
			}
			time.Sleep(wait) // Moves the bubble's clock, without really waiting.
		}

		var logs bytes.Buffer
		keeper, newErr := hookeep.New(hookeep.Config{
			Logger:       slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{ReplaceAttr: onlyReason})),
			MaxBodyBytes: int64(len(sample.Body)) + 1,
		})
		if newErr != nil {
			err = newErr
			return
		}
		source, sourceErr := keeper.Source(config)
		if sourceErr != nil {
			err = sourceErr
			return
		}
		path := sample.Path
		if path == "" {
			path = "/"
		}
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(sample.Body))
		for name, values := range sample.Header {
			for _, value := range values {
				r.Header.Add(name, value) // Accepts names in any letter case.
			}
		}
		request := hookeep.Request{URL: r.URL, Header: r.Header, Body: sample.Body}
		if eventType, typeErr := config.Type.Extract(request); typeErr == nil && eventType != "" {
			source.Handle(eventType, func(_ context.Context, e hookeep.Event) error {
				event = e
				return nil
			})
		}

		w := httptest.NewRecorder()
		source.ServeHTTP(w, r)
		if w.Code != http.StatusOK || event.Type == "" {
			err = fmt.Errorf("got a %d response: %s", w.Code, bytes.TrimSpace(logs.Bytes()))
		}
	})
	return event, err
}

// onlyReason drops the time, level and source name from log output.
func onlyReason(_ []string, a slog.Attr) slog.Attr {
	switch a.Key {
	case slog.TimeKey, slog.LevelKey, "source":
		return slog.Attr{}
	}
	return a
}
