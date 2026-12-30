package hookeep

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const marker = "do-not-leak"

func TestPrintingHidesSecretsAndPayloads(t *testing.T) {
	secrets := NewSecrets(marker, marker+"-old")
	values := map[string]any{
		"event":            Event{Source: "stripe", Payload: []byte(marker)},
		"event pointer":    &Event{Source: "stripe", Payload: []byte(marker)},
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

// The draft must never accept a webhook.
func TestDraftFailsClosed(t *testing.T) {
	for _, v := range []Verifier{HMAC{}, TimestampedHMAC{}, SharedSecret{}} {
		if err := v.Verify(t.Context(), Request{}); err == nil {
			t.Errorf("%T accepted a request", v)
		}
	}
	w := httptest.NewRecorder()
	new(Source).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", nil))
	if w.Code != http.StatusNotImplemented {
		t.Errorf("status = %d, want %d", w.Code, http.StatusNotImplemented)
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
