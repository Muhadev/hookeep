package hookeep

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestFromJSON(t *testing.T) {
	id := []string{"data", "id"}
	tests := []struct {
		name string
		path []string
		body string
		want string // Empty means an error.
	}{
		{"string", []string{"id"}, `{"id":"evt_1"}`, "evt_1"},
		{"nested, with spaces", id, ` { "data" : { "id" : "a" } } `, "a"},
		{"escaped", []string{"id"}, `{"id":"\u0061\/b"}`, "a/b"},
		{"number", id, `{"data":{"id":302961}}`, "302961"},
		{"large number is exact", id, `{"data":{"id":9007199254740993}}`, "9007199254740993"},
		{"name containing a dot", []string{"a.b"}, `{"a.b":"x"}`, "x"},
		{"name case matters", []string{"id"}, `{"ID":"wrong","id":"right"}`, "right"},

		{"missing", []string{"id"}, `{"ID":"evt_1"}`, ""},
		{"empty string", []string{"id"}, `{"id":""}`, ""},
		{"null", []string{"id"}, `{"id":null}`, ""},
		{"null parent", id, `{"data":null}`, ""},
		{"parent is a string", id, `{"data":"x"}`, ""},
		{"fraction", []string{"id"}, `{"id":1.5}`, ""},
		{"exponent", []string{"id"}, `{"id":1e3}`, ""},
		{"bool", []string{"id"}, `{"id":true}`, ""},
		{"object", []string{"id"}, `{"id":{}}`, ""},
		{"zero byte", []string{"id"}, `{"id":"a\u0000"}`, ""},
		{"invalid UTF-8", []string{"id"}, "{\"id\":\"a\xff\"}", ""},
		{"half a surrogate pair", []string{"id"}, `{"id":"\ud800"}`, ""},
		{"too long", []string{"id"}, `{"id":"` + strings.Repeat("a", 256) + `"}`, ""},
		{"text after the object", []string{"id"}, `{"id":"a"} {"id":"b"}`, ""},
		{"not JSON", []string{"id"}, `id=1`, ""},
		{"empty body", []string{"id"}, ``, ""},
		{"no path", nil, `{"id":"a"}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := extract(FromJSON(tt.path...), Request{Body: []byte(tt.body)})
			if tt.want == "" && err == nil {
				t.Errorf("got %q, want an error", got)
			}
			if tt.want != "" && (got != tt.want || err != nil) {
				t.Errorf("got %q, %v, want %q", got, err, tt.want)
			}
		})
	}
}

func TestFromHeader(t *testing.T) {
	r := Request{Header: http.Header{"X-Event": {"push"}, "X-Twice": {"a", "b"}}}
	if got, err := extract(FromHeader("x-event"), r); got != "push" || err != nil {
		t.Errorf("got %q, %v", got, err)
	}
	for _, name := range []string{"X-Twice", "X-Missing"} {
		if got, err := extract(FromHeader(name), r); err == nil {
			t.Errorf("%s: got %q, want an error", name, got)
		}
	}
}

func constant(value string) Extractor {
	return ExtractorFunc(func(Request) (string, error) { return value, nil })
}

func TestJoin(t *testing.T) {
	r := Request{Body: []byte(`{"event":"charge.success","data":{"id":302961}}`)}
	got, err := extract(Join(FromJSON("event"), FromJSON("data", "id")), r)
	if got != "charge.success:302961" || err != nil {
		t.Errorf("got %q, %v", got, err)
	}
	if got, err := extract(Join(FromJSON("event"), FromJSON("missing")), r); err == nil {
		t.Errorf("got %q for a missing part, want an error", got)
	}
	if got, err := extract(Join(constant("a"), constant("")), r); err == nil {
		t.Errorf("got %q for an empty part, want an error", got)
	}
}

// Two events with different values must never share a key.
func FuzzJoin(f *testing.F) {
	f.Add("a:b", "c", "a", "b:c")
	f.Add(`a\`, ":b", `a\:`, "b")
	f.Fuzz(func(t *testing.T, a, b, c, d string) {
		first, err1 := Join(constant(a), constant(b)).Extract(Request{})
		second, err2 := Join(constant(c), constant(d)).Extract(Request{})
		if err1 != nil || err2 != nil {
			return
		}
		if (first == second) != (a == c && b == d) {
			t.Errorf("(%q, %q) gives %q and (%q, %q) gives %q", a, b, first, c, d, second)
		}
		single, err := Join(constant(a + b)).Extract(Request{})
		if err == nil && single == first {
			t.Errorf("one value and two values both give %q", first)
		}
	})
}

// FromJSON must agree with a plain decode of the same document.
func FuzzFromJSON(f *testing.F) {
	f.Add([]byte(`{"id":"evt_1"}`))
	f.Add([]byte(`{"id":-12,"id":"x"}`))
	f.Add([]byte(`{"id":"\ud800"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		got, err := extract(FromJSON("id"), Request{Body: body})
		if err != nil {
			return
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.UseNumber()
		var want map[string]any
		if err := decoder.Decode(&want); err != nil {
			t.Fatalf("read %q from invalid JSON: %v", got, err)
		}
		switch id := want["id"].(type) {
		case string:
			if got != id {
				t.Errorf("got %q, want %q", got, id)
			}
		case json.Number:
			if got != id.String() {
				t.Errorf("got %q, want %q", got, id)
			}
		default:
			t.Errorf("got %q from a %T", got, id)
		}
	})
}

func TestBodyHash(t *testing.T) {
	const want = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" // sha256sum of "hello".
	if got, err := extract(BodyHash(), Request{Body: []byte("hello")}); got != want || err != nil {
		t.Errorf("got %q, %v", got, err)
	}
}
