package hookeep

import (
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func requestWith(header, value, body string) Request {
	return Request{Header: http.Header{http.CanonicalHeaderKey(header): {value}}, Body: []byte(body)}
}

// The expected signatures come from outside this library: RFC 4231 test case
// 2, GitHub's documentation and the openssl command.
func TestHMAC(t *testing.T) {
	const rfcBody = "what do ya want for nothing?"
	const rfc512 = "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554" +
		"9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
	rfc256 := HMAC{Header: "X-Sig", Algorithm: SHA256, Encoding: Hex, Secrets: NewSecrets("Jefe")}
	const rfc256Sig = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
	github := HMAC{Header: "X-Hub-Signature-256", Prefix: "sha256=", Algorithm: SHA256, Encoding: Hex,
		Secrets: NewSecrets("It's a Secret to Everybody")}
	const githubSig = "757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"

	tests := []struct {
		name     string
		verifier HMAC
		value    string
		body     string
		ok       bool
	}{
		{"sha256 hex", rfc256, rfc256Sig, rfcBody, true},
		{"sha512 hex", HMAC{Header: "X-Sig", Algorithm: SHA512, Encoding: Hex, Secrets: NewSecrets("Jefe")}, rfc512, rfcBody, true},
		{"sha256 base64", HMAC{Header: "X-Sig", Algorithm: SHA256, Encoding: Base64, Secrets: NewSecrets("whsec_test")},
			"Aw+jskE9GZPFUTZL1Tu5s+21wMNNVdumraYEEkVjKBE=", `{"id":"evt_1"}`, true},
		{"prefix", github, "sha256=" + githubSig, "Hello, World!", true},
		{"old secret still accepted", HMAC{Header: "X-Sig", Algorithm: SHA256, Encoding: Hex, Secrets: NewSecrets("new", "Jefe")}, rfc256Sig, rfcBody, true},

		{"prefix missing", github, githubSig, "Hello, World!", false},
		{"wrong secret", HMAC{Header: "X-Sig", Algorithm: SHA256, Encoding: Hex, Secrets: NewSecrets("jefe")}, rfc256Sig, rfcBody, false},
		{"wrong algorithm", HMAC{Header: "X-Sig", Algorithm: SHA512, Encoding: Hex, Secrets: NewSecrets("Jefe")}, rfc256Sig, rfcBody, false},
		{"wrong encoding", rfc256, "Aw+jskE9GZPFUTZL1Tu5s+21wMNNVdumraYEEkVjKBE=", `{"id":"evt_1"}`, false},
		{"truncated signature", rfc256, rfc256Sig[:62], rfcBody, false},
		{"longer signature", rfc256, rfc256Sig + "00", rfcBody, false},
		{"empty header", rfc256, "", rfcBody, false},
		{"empty secret never matches", HMAC{Header: "X-Sig", Algorithm: SHA256, Encoding: Hex, Secrets: NewSecrets("")},
			// HMAC-SHA256 of an empty body with an empty key.
			"b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad", "", false},
		{"zero value", HMAC{}, rfc256Sig, rfcBody, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := tt.verifier.Header
			if header == "" {
				header = "X-Sig"
			}
			err := tt.verifier.Verify(t.Context(), requestWith(header, tt.value, tt.body))
			if (err == nil) != tt.ok {
				t.Errorf("err = %v, want ok = %v", err, tt.ok)
			}
		})
	}

	t.Run("repeated header", func(t *testing.T) {
		r := requestWith("X-Sig", rfc256Sig, rfcBody)
		r.Header.Add("X-Sig", rfc256Sig)
		if rfc256.Verify(t.Context(), r) == nil {
			t.Error("accepted a repeated signature header")
		}
	})
	t.Run("no header", func(t *testing.T) {
		if rfc256.Verify(t.Context(), Request{Body: []byte(rfcBody)}) == nil {
			t.Error("accepted a request with no signature")
		}
	})
}

func TestHMACRejectsEveryChangedByte(t *testing.T) {
	body := []byte(`{"id":"evt_1"}`)
	signature, _ := base64.StdEncoding.DecodeString("Aw+jskE9GZPFUTZL1Tu5s+21wMNNVdumraYEEkVjKBE=")
	v := HMAC{Header: "X-Sig", Algorithm: SHA256, Encoding: Hex, Secrets: NewSecrets("whsec_test")}
	verify := func() error {
		return v.Verify(t.Context(), requestWith("X-Sig", hex.EncodeToString(signature), string(body)))
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{body, signature} {
		for i := range data {
			data[i] ^= 1
			if verify() == nil {
				t.Errorf("accepted a change to byte %d", i)
			}
			data[i] ^= 1
		}
	}
}

const (
	timestampedAt     = 1700000000
	timestampedBody   = `{"id":"evt_1"}`
	timestampedSHA256 = "c89214b5b5da833daed6f0b8c5bb6bd58cea9022bd80ccc78230f3942d632925"
	timestampedSHA512 = "29802fda59098918840a210b11523d6f88b9ee1150fd4c08ab15b091820f6d5c" +
		"a5776cd825b811336324ff25c86cf9c068c4110b6ebbc20240797e22632abbab"
)

func TestTimestampedHMAC(t *testing.T) {
	zeros := strings.Repeat("0", 64)
	good := "t=1700000000,v1=" + timestampedSHA256
	tests := []struct {
		name   string
		value  string
		offset time.Duration // Current time, relative to the signed timestamp.
		change func(*TimestampedHMAC)
		ok     bool
	}{
		{name: "valid", value: good, ok: true},
		{name: "sha512", value: "t=1700000000,v1=" + timestampedSHA512, change: func(v *TimestampedHMAC) { v.Algorithm = SHA512 }, ok: true},
		{name: "spaces and other order", value: "v1=" + timestampedSHA256 + ", t=1700000000", ok: true},
		{name: "one of two signatures matches", value: "t=1700000000,v1=" + zeros + ",v1=" + timestampedSHA256, ok: true},
		{name: "other schemes are ignored", value: good + ",v0=nonsense", ok: true},
		{name: "old secret", value: good, change: func(v *TimestampedHMAC) { v.Secrets = NewSecrets("new", "whsec_test") }, ok: true},
		{name: "exactly 5 minutes old", value: good, offset: 5 * time.Minute, ok: true},
		{name: "exactly 5 minutes ahead", value: good, offset: -5 * time.Minute, ok: true},
		{name: "wider tolerance", value: good, offset: time.Hour, change: func(v *TimestampedHMAC) { v.Tolerance = time.Hour }, ok: true},

		{name: "too old", value: good, offset: 5*time.Minute + time.Second},
		{name: "too far ahead", value: good, offset: -5*time.Minute - time.Second},
		{name: "timestamp changed", value: "t=1700000001,v1=" + timestampedSHA256},
		{name: "timestamp with a sign", value: "t=+1700000000,v1=" + timestampedSHA256},
		{name: "timestamp overflows", value: "t=99999999999999999999,v1=" + timestampedSHA256},
		{name: "two timestamps", value: "t=1,t=1700000000,v1=" + timestampedSHA256},
		{name: "no timestamp", value: "v1=" + timestampedSHA256},
		{name: "no signature", value: "t=1700000000"},
		{name: "downgraded to another scheme", value: "t=1700000000,v0=" + timestampedSHA256},
		{name: "not hex", value: "t=1700000000,v1=zz"},
		{name: "too many signatures", value: "t=1700000000" + strings.Repeat(",v1="+zeros, 10) + ",v1=" + timestampedSHA256},
		{name: "header too long", value: good + strings.Repeat(",x=1", 1100)},
		{name: "wrong secret", value: good, change: func(v *TimestampedHMAC) { v.Secrets = NewSecrets("other") }},
		{name: "zero value", value: good, change: func(v *TimestampedHMAC) { *v = TimestampedHMAC{} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { // Gives the test its own clock.
				time.Sleep(time.Until(time.Unix(timestampedAt, 0).Add(tt.offset)))
				v := TimestampedHMAC{Header: "X-Sig", Algorithm: SHA256, Secrets: NewSecrets("whsec_test")}
				if tt.change != nil {
					tt.change(&v)
				}
				err := v.Verify(t.Context(), requestWith("X-Sig", tt.value, timestampedBody))
				if (err == nil) != tt.ok {
					t.Errorf("err = %v, want ok = %v", err, tt.ok)
				}
			})
		})
	}
}

func TestSharedSecret(t *testing.T) {
	v := SharedSecret{Header: "verif-hash", Secrets: NewSecrets("current", "previous")}
	for value, ok := range map[string]bool{
		"current": true, "previous": true,
		"": false, "curren": false, "current ": false, "Current": false,
	} {
		if err := v.Verify(t.Context(), requestWith("verif-hash", value, "")); (err == nil) != ok {
			t.Errorf("%q: err = %v, want ok = %v", value, err, ok)
		}
	}
	if (SharedSecret{Header: "verif-hash"}).Verify(t.Context(), requestWith("verif-hash", "", "")) == nil {
		t.Error("a verifier with no secrets accepted a request")
	}
}

// Whatever the header says, it must not be accepted without the signature.
func FuzzTimestampedHMAC(f *testing.F) {
	f.Add("t=1700000000,v1=" + timestampedSHA256)
	f.Add("t=,v1=")
	f.Add(",,=,t=1,v1=00,v1")
	f.Fuzz(func(t *testing.T, value string) {
		v := TimestampedHMAC{Header: "X-Sig", Algorithm: SHA256, Secrets: NewSecrets("whsec_test"),
			Tolerance: 1 << 62} // Leaves only the signature to reject a request.
		err := v.Verify(t.Context(), requestWith("X-Sig", value, timestampedBody))
		if err == nil && !strings.Contains(strings.ToLower(value), timestampedSHA256) {
			t.Errorf("accepted %q", value)
		}
	})
}

// Values from Slack's documentation on verifying requests.
func TestHMACWithTimestampHeader(t *testing.T) {
	const body = "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V" +
		"&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=" +
		"&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN" +
		"&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c"
	v := HMAC{Header: "X-Sig", Prefix: "v0=", Algorithm: SHA256, Encoding: Hex,
		Secrets:   NewSecrets("8f742231b10e8888abcd99yyyzzz85a5"),
		Timestamp: Timestamp{Header: "X-Time", Format: "v0:{timestamp}:"}}
	tests := []struct {
		name  string
		times []string
		after time.Duration
		ok    bool
	}{
		{"valid", []string{"1531420618"}, 0, true},
		{"5 minutes old", []string{"1531420618"}, 5 * time.Minute, true},
		{"too old", []string{"1531420618"}, 5*time.Minute + time.Second, false},
		{"too far ahead", []string{"1531420618"}, -5*time.Minute - time.Second, false},
		{"changed", []string{"1531420619"}, 0, false},
		{"missing", nil, 0, false},
		{"repeated", []string{"1531420618", "1531420618"}, 0, false},
		{"not a number", []string{"now"}, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				time.Sleep(time.Until(time.Unix(1531420618, 0).Add(tt.after)))
				r := requestWith("X-Sig", "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503", body)
				r.Header["X-Time"] = tt.times
				if err := v.Verify(t.Context(), r); (err == nil) != tt.ok {
					t.Errorf("err = %v, want ok = %v", err, tt.ok)
				}
			})
		})
	}
}

// A widely published example from Standard Webhooks libraries.
const (
	standardSecret    = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	standardSignature = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
	standardBody      = `{"test": 2432232314}`
	standardSignedAt  = 1614265330
)

func standardRequest(signature string) Request {
	r := requestWith("webhook-signature", signature, standardBody)
	r.Header.Set("webhook-id", "msg_p5jXN8AQM9LWM0D4loKWxJek")
	r.Header.Set("webhook-timestamp", "1614265330")
	return r
}

func TestStandardWebhooks(t *testing.T) {
	good := StandardWebhooks{Secrets: NewSecrets(standardSecret)}
	other := "v1," + strings.Repeat("A", 43) + "="
	tests := []struct {
		name      string
		verifier  StandardWebhooks
		signature string
		after     time.Duration
		change    func(*Request)
		ok        bool
	}{
		{name: "valid", verifier: good, signature: standardSignature, ok: true},
		{name: "secret without whsec_", verifier: StandardWebhooks{Secrets: NewSecrets(standardSecret[6:])}, signature: standardSignature, ok: true},
		{name: "old secret", verifier: StandardWebhooks{Secrets: NewSecrets("whsec_bmV3", standardSecret)}, signature: standardSignature, ok: true},
		{name: "several signatures", verifier: good, signature: other + " v1a,ignored " + standardSignature, ok: true},

		{name: "wrong secret", verifier: StandardWebhooks{Secrets: NewSecrets("whsec_bmV3")}, signature: standardSignature},
		{name: "too old", verifier: good, signature: standardSignature, after: 5*time.Minute + time.Second},
		{name: "only another version", verifier: good, signature: "v1a" + standardSignature[2:]},
		{name: "not base64", verifier: good, signature: "v1,!"},
		{name: "other spelling of the signature", verifier: good, signature: strings.Replace(standardSignature, "1OE=", "1OH=", 1)},
		{name: "too many signatures", verifier: good, signature: strings.Repeat(other+" ", 10) + standardSignature},
		{name: "header too long", verifier: good, signature: standardSignature + strings.Repeat(" x", 3000)},
		{name: "changed ID", verifier: good, signature: standardSignature, change: func(r *Request) { r.Header.Set("webhook-id", "msg_2") }},
		{name: "no ID", verifier: good, signature: standardSignature, change: func(r *Request) { r.Header.Del("webhook-id") }},
		{name: "changed body", verifier: good, signature: standardSignature, change: func(r *Request) { r.Body = []byte(`{}`) }},
		{name: "zero value", signature: standardSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				time.Sleep(time.Until(time.Unix(standardSignedAt, 0).Add(tt.after)))
				r := standardRequest(tt.signature)
				if tt.change != nil {
					tt.change(&r)
				}
				if err := tt.verifier.Verify(t.Context(), r); (err == nil) != tt.ok {
					t.Errorf("err = %v, want ok = %v", err, tt.ok)
				}
			})
		})
	}
}

// RFC 8032, section 7.1, test 3.
func TestEd25519(t *testing.T) {
	const key = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
	const signature = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
		"18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
	v := Ed25519{Header: "X-Sig", PublicKeys: []string{discardKey, key}}
	if err := v.Verify(t.Context(), requestWith("X-Sig", signature, "\xaf\x82")); err != nil {
		t.Errorf("valid request: %v", err)
	}
	for name, r := range map[string]Request{
		"changed body":    requestWith("X-Sig", signature, "\xaf\x83"),
		"short signature": requestWith("X-Sig", signature[:126], "\xaf\x82"),
		"not hex":         requestWith("X-Sig", "zz", "\xaf\x82"),
		"no signature":    {Body: []byte("\xaf\x82")},
	} {
		if v.Verify(t.Context(), r) == nil {
			t.Errorf("accepted a request with: %s", name)
		}
	}
	if (Ed25519{Header: "X-Sig"}).Verify(t.Context(), requestWith("X-Sig", signature, "\xaf\x82")) == nil {
		t.Error("a verifier with no keys accepted a request")
	}
}

// Another valid public key, from RFC 8032, section 7.1, test 1.
const discardKey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

func FuzzStandardWebhooks(f *testing.F) {
	f.Add(standardSignature)
	f.Add("v1, v1,= ,v1")
	f.Add(strings.Replace(standardSignature, "1OE=", "1OH=", 1)) // Once accepted.
	f.Fuzz(func(t *testing.T, value string) {
		v := StandardWebhooks{Secrets: NewSecrets(standardSecret), Tolerance: 1 << 62}
		err := v.Verify(t.Context(), standardRequest(value))
		if err == nil && !strings.Contains(strings.NewReplacer("\r", "", "\n", "").Replace(value), standardSignature) {
			t.Errorf("accepted %q", value)
		}
	})
}

func TestURLSecret(t *testing.T) {
	const current, old = "current-secret_0123456789abcdefgh", "previous-secret-0123456789abcdefgh"
	v := URLSecret{Secrets: NewSecrets(current, old)}
	for path, ok := range map[string]bool{
		"/hooks/" + current:       true,
		"/hooks/" + old:           true,
		current:                   true,
		"/hooks/" + current + "/": false,
		"/" + current + "/x":      false,
		"/hooks/x" + current:      false,
		"/hooks/":                 false,
		"":                        false,
	} {
		if err := v.Verify(t.Context(), Request{URL: &url.URL{Path: path}}); (err == nil) != ok {
			t.Errorf("%q: err = %v, want ok = %v", path, err, ok)
		}
	}
	if v.Verify(t.Context(), Request{}) == nil {
		t.Error("accepted a request without a URL")
	}
	if (URLSecret{}).Verify(t.Context(), Request{URL: &url.URL{Path: "/"}}) == nil {
		t.Error("the zero value accepted a request")
	}
}
