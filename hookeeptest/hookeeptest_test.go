package hookeeptest

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/muhadev/hookeep"
)

// stripeConfig matches the source in examples/quickstart.
func stripeConfig() hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "stripe",
		Verifier: hookeep.TimestampedHMAC{
			Header:    "Stripe-Signature",
			Algorithm: hookeep.SHA256,
			Secrets:   hookeep.NewSecrets("whsec_test"),
		},
		Type: hookeep.FromJSON("type"),
		Key:  hookeep.FromJSON("id"),
	}
}

// The signature comes from the openssl command.
func stripeSample() Sample {
	return Sample{
		Name:   "paid",
		Header: http.Header{"Stripe-Signature": {"t=1700000000,v1=4aa90aa69730f112c87accbf54203d1076675eae3b18a5cb82b5ab9e7f5cd5bc,v0=ignored"}},
		Body:   []byte(`{"id":"evt_1","type":"invoice.paid"}`),
		SentAt: time.Unix(1700000000, 0),
	}
}

func TestCheckStripe(t *testing.T) {
	resent := stripeSample()
	resent.Name = "paid, resent an hour later"
	resent.Header = http.Header{"Stripe-Signature": {"t=1700003600,v1=96f594980921a761e5a5ba873d0c8ca883cba39f143c2a85bc286e973e026ad2"}}
	resent.SentAt = time.Unix(1700003600, 0)
	Check(t, stripeConfig(), stripeSample(), resent)
}

func TestCheckFindsProblems(t *testing.T) {
	accept := func(key hookeep.Extractor) hookeep.SourceConfig {
		return hookeep.SourceConfig{
			Name:     "custom",
			Verifier: hookeep.SharedSecret{Header: "X-Secret", Secrets: hookeep.NewSecrets("s3cret")},
			Type:     hookeep.FromJSON("type"),
			Key:      key,
		}
	}
	custom := func(name, delivery, body string) Sample {
		return Sample{Name: name, Body: []byte(body),
			Header: http.Header{"X-Secret": {"s3cret"}, "X-Delivery": {delivery}}}
	}
	change := func(f func(*Sample)) []Sample {
		s := stripeSample()
		f(&s)
		return []Sample{s}
	}
	noSecret := stripeConfig()
	noSecret.Verifier = hookeep.TimestampedHMAC{Header: "Stripe-Signature", Algorithm: hookeep.SHA256}

	tests := []struct {
		name    string
		config  hookeep.SourceConfig
		samples []Sample
		want    string
	}{
		{"changed body", stripeConfig(), change(func(s *Sample) { s.Body = append(s.Body, ' ') }), "signature doesn't match"},
		{"no time given", stripeConfig(), change(func(s *Sample) { s.SentAt = time.Time{} }), "timestamp is too far"},
		{"impossible time", stripeConfig(), change(func(s *Sample) { s.SentAt = time.Unix(1, 0) }), "SentAt is before"},
		{"bad config", noSecret, []Sample{stripeSample()}, "no secrets"},
		{"no type", accept(hookeep.FromJSON("id")), []Sample{custom("a", "1", `{"id":"1"}`)}, "can't read the event type"},
		{"no key", accept(hookeep.FromJSON("id")), []Sample{custom("a", "1", `{"type":"paid"}`)}, "can't read the event key"},
		{"key is not unique", accept(hookeep.FromJSON("customer")), []Sample{
			custom("first", "1", `{"type":"paid","customer":"c1","amount":1}`),
			custom("second", "2", `{"type":"paid","customer":"c1","amount":2}`),
		}, "first and second are different but share the key \"c1\""},
		{"key changes when resent", accept(hookeep.FromHeader("X-Delivery")), []Sample{
			custom("first", "1", `{"type":"paid"}`),
			custom("again", "2", `{"type":"paid"}`),
		}, "first and again are the same but have the keys"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			problems := check(t, tt.config, tt.samples)
			if len(problems) != 1 || !strings.Contains(problems[0], tt.want) {
				t.Errorf("problems = %q, want one containing %q", problems, tt.want)
			}
		})
	}
}
