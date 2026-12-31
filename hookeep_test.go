package hookeep

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
)

const marker = "do-not-leak"

// Printers can't call String on a value in an unexported field.
func TestPrintingHidesNestedSecrets(t *testing.T) {
	source := newTestSource(t, Config{}, func(context.Context, Event) error { return nil }).Source
	source.config.Verifier = HMAC{Secrets: NewSecrets(marker)}
	type app struct {
		config  SourceConfig
		secrets Secrets
	}
	for _, value := range []any{source, *source, app{source.config, NewSecrets(marker)}} {
		var out bytes.Buffer
		fmt.Fprintf(&out, "%v %+v %#v", value, value, value)
		slog.New(slog.NewTextHandler(&out, nil)).Info("text", "value", value)
		if strings.Contains(out.String(), marker) {
			t.Errorf("printing a %T shows the secret", value)
		}
	}
}

func TestPrintingHidesSecretsAndPayloads(t *testing.T) {
	secrets := NewSecrets(marker, marker+"-old")
	values := map[string]any{
		"event":            Event{Source: "stripe", Payload: []byte(marker)},
		"event header":     Event{Header: http.Header{"X": {marker}}},
		"event pointer":    &Event{Source: "stripe", Payload: []byte(marker)},
		"request":          Request{Header: http.Header{"X": {marker}}, Body: []byte(marker)},
		"secrets":          secrets,
		"hmac":             HMAC{Secrets: secrets},
		"timestamped hmac": TimestampedHMAC{Secrets: secrets},
		"shared secret":    SharedSecret{Secrets: secrets},
		"source config":    SourceConfig{Verifier: HMAC{Secrets: secrets}},
	}
	// %v prints a []byte as decimal numbers, so look for that form too.
	decimal := strings.Trim(fmt.Sprint([]byte(marker)), "[]")

	for name, value := range values {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			fmt.Fprintf(&out, "%v\n%+v\n%#v\n%s\n", value, value, value, value)
			slog.New(slog.NewTextHandler(&out, nil)).Info("text", "value", value)
			if _, ok := value.(SourceConfig); !ok { // Has funcs, so not JSON.
				slog.New(slog.NewJSONHandler(&out, nil)).Info("json", "value", value)
			}
			if got := out.String(); strings.Contains(got, marker) || strings.Contains(got, decimal) {
				t.Errorf("output leaks the marker:\n%s", got)
			}
		})
	}
}

func TestPermanent(t *testing.T) {
	cause := errors.New("cause")
	err := fmt.Errorf("wrapped: %w", Permanent(cause))
	if !IsPermanent(err) || !errors.Is(err, cause) {
		t.Errorf("IsPermanent = %v, errors.Is = %v, want both true", IsPermanent(err), errors.Is(err, cause))
	}
	if IsPermanent(cause) || IsPermanent(nil) || Permanent(nil) != nil {
		t.Error("ordinary and nil errors must not be permanent")
	}
}

func TestReadmeMatchesQuickstart(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile("examples/quickstart/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(readme, append([]byte("```go\n"), append(example, "```"...)...)) {
		t.Error("the README example differs from examples/quickstart/main.go")
	}
}
