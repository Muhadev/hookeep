package providers

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/muhadev/hookeep"
	"github.com/muhadev/hookeep/hookeeptest"
)

// The bodies follow each provider's documentation, and the signatures come from
// the openssl command. They are not recorded from the providers.

const (
	signedAt      = 1700000000
	discordKey    = "ebf05f59b6282942e6fbe844572ab0fe89cde7dfe0d82103495ac0dfdb3b8fb7"
	standardKey   = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	paystackBody  = `{"event":"charge.success","data":{"id":302961,"reference":"ref_1","status":"success"}}`
	paystackBody2 = `{"event":"charge.success","data":{"id":302962,"reference":"ref_2","status":"success"}}`
	discordBody   = `{"version":1,"type":1,"event":{"type":"ENTITLEMENT_CREATE","timestamp":"2023-11-14T22:13:20.000000","data":{"id":"1"}}}`
	zoomBody      = `{"event":"meeting.started","event_ts":1700000000000,"payload":{"object":{"id":"1"}}}`
)

type want struct{ eventType, key string }

func header(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i < len(pairs); i += 2 {
		h.Set(pairs[i], pairs[i+1])
	}
	return h
}

func slack(signature string) http.Header {
	return header("X-Slack-Request-Timestamp", "1700000000", "X-Slack-Signature", "v0="+signature)
}

func zoom(signature string) http.Header {
	return header("x-zm-request-timestamp", "1700000000", "x-zm-signature", "v0="+signature)
}

func discord(signature string) http.Header {
	return header("X-Signature-Timestamp", "1700000000", "X-Signature-Ed25519", signature)
}

func TestProviders(t *testing.T) {
	const github = "d8f89f0618acd61fe621aa4e64078c0e2bca15d0b578b7f3eb734f55883c5320"
	tests := []struct {
		name   string
		config hookeep.SourceConfig
		header http.Header
		body   string
		want   want
	}{
		{"Stripe", Stripe("whsec_test"),
			header("Stripe-Signature", "t=1700000000,v1=4aa90aa69730f112c87accbf54203d1076675eae3b18a5cb82b5ab9e7f5cd5bc"),
			`{"id":"evt_1","type":"invoice.paid"}`, want{"invoice.paid", "evt_1"}},
		{"Paystack", Paystack("whsec_test"),
			header("Paystack-Signature", "t=1700000000,v1=7da2a32d899e69fbb68d17bca48f1bab3d02ef4ffe250a4627e3eb0c689e94956b7a396e6365d43298177c401d2e0a5c7a2b42e35a7c53deddf61d6d952d715f"),
			paystackBody, want{"charge.success", "charge.success:302961"}},
		{"PaystackDeprecated", PaystackDeprecated("test-api-key"),
			header("X-Paystack-Signature", "8fb9291b17f1fc062f68e0a663e9913449fcce3fefc08f69bf50c82224da5b40d3eeea62b6045fa31c085b39090f6bc5f2e7fe5f6230814997936da63d479c64"),
			paystackBody, want{"charge.success", "charge.success:302961"}},
		{"Flutterwave, webhook_id", Flutterwave("test-hash"),
			header("flutterwave-signature", "p7C3KX3rtbQ0/Y0lcBICP3UqJI8yk5Rw+jJaL9hrPTs="),
			`{"webhook_id":"wbk_1","timestamp":1700000000000,"type":"charge.completed","data":{"id":"chg_1","status":"succeeded"}}`, want{"charge.completed", "wbk_1"}},
		{"Flutterwave, id", Flutterwave("test-hash"),
			header("flutterwave-signature", "IalGFNcG9eevsQ6xY2mTJzIE055+3OvwfFi/lEAAxbg="),
			`{"id":"wbk_2","timestamp":1700000000000,"type":"charge.completed","data":{"id":"chg_2","status":"failed"}}`, want{"charge.completed", "wbk_2"}},
		{"FlutterwaveV3", FlutterwaveV3("test-hash"), header("verif-hash", "test-hash"),
			`{"event":"charge.completed","data":{"id":285959875,"status":"successful"}}`, want{"charge.completed", "charge.completed:285959875:successful"}},
		{"GitHub", GitHub("secret"),
			header("X-Hub-Signature-256", "sha256="+github, "X-GitHub-Event", "push", "X-GitHub-Delivery", "72d3162e"),
			`{"ref":"refs/heads/main"}`, want{"push", "72d3162e"}},
		{"Shopify", Shopify("secret"),
			header("X-Shopify-Hmac-SHA256", "A971iWIMgT8Zj9A9eWfikrFj7wQ16/Qwcc4OlRl2PLc=", "X-Shopify-Topic", "orders/create",
				"X-Shopify-Webhook-Id", "wh_1", "X-Shopify-Event-Id", "ev_1"),
			`{"id":1}`, want{"orders/create", "wh_1"}},
		{"Slack", Slack("secret"), slack("088cbd40ad55f4be07cc68b6ec2cb2b8e067941fa6130c2a0d89bce6c6ae5932"),
			`{"type":"event_callback","event_id":"Ev1","event":{"type":"app_mention"}}`, want{"app_mention", "Ev1"}},
		{"Zoom", Zoom("secret"), zoom("ae8dde93726b18f1aede706b277086372eedf10f0074071e7e2ff2158d34fb51"),
			zoomBody, want{"meeting.started", "1b254d2febff6b46f7f3ee59ac328f04b5c78b218fbab4a72bb1bf148e871832"}},
		{"Meta", Meta("secret", "token"),
			header("X-Hub-Signature-256", "sha256=56a21e195072d3c07ec2bbf608e0dfeaf322e1917ec30f0cb399c2a43588216e"),
			`{"object":"whatsapp_business_account","entry":[]}`, want{"whatsapp_business_account", "9857fe35c06c25fc654f5b1baaff4d59c1485d4f042fcaee4ceefb314c14e7ea"}},
		{"Discord", Discord(discordKey), discord("31eb40adc1b294f1a93dc573c01c6f1f35b754d5a58f66198d11f732949df3fb7d515c3ce20b7dc944b6b6cc38b9f0df1d5d305fc9b8ae47280aa2c48cf6b30a"),
			discordBody, want{"ENTITLEMENT_CREATE", "7520abb539da264948d0b108f8872a2937e46bba21c0aeb1eb8701865743f437"}},
		{"StandardWebhooks", StandardWebhooks("acme", standardKey),
			header("webhook-id", "msg_1", "webhook-timestamp", "1700000000", "webhook-signature", "v1,kOj2q0zEj64xJ4CFAG8P/pkBWowoZLHSfYwlNdsAFT8="),
			`{"type":"user.created"}`, want{"user.created", "msg_1"}},
		{"Svix", Svix("clerk", standardKey),
			header("svix-id", "msg_1", "svix-timestamp", "1700000000", "svix-signature", "v1,kOj2q0zEj64xJ4CFAG8P/pkBWowoZLHSfYwlNdsAFT8="),
			`{"type":"user.created"}`, want{"user.created", "msg_1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hookeeptest.Check(t, tt.config, hookeeptest.Sample{
				Name: "sample", Header: tt.header, Body: []byte(tt.body), SentAt: time.Unix(signedAt, 0),
			})
			got := want{}
			code, _, _ := send(t, tt.config, 0, request(http.MethodPost, "/", tt.header, tt.body), &got)
			if code != http.StatusOK || got != tt.want {
				t.Errorf("status = %d, got %+v, want %+v", code, got, tt.want)
			}
			// A changed body must be rejected by everything but FlutterwaveV3,
			// which has no signature.
			got = want{}
			code, _, _ = send(t, tt.config, 0, request(http.MethodPost, "/", tt.header, tt.body+" "), &got)
			if rejected := code == http.StatusUnauthorized && got == (want{}); rejected == (tt.name == "FlutterwaveV3") {
				t.Errorf("changed body: status = %d", code)
			}
		})
	}
}

func request(method, target string, h http.Header, body string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header = h.Clone()
	return r
}

// send runs a request through a source, some time after it was signed. If a
// handler runs, it fills in got.
func send(t *testing.T, config hookeep.SourceConfig, after time.Duration, r *http.Request, got *want) (int, http.Header, string) {
	t.Helper()
	w := httptest.NewRecorder()
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Unix(signedAt, 0).Add(after)))
		keeper, err := hookeep.New(hookeep.Config{Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		source, err := keeper.Source(config)
		if err != nil {
			t.Fatal(err)
		}
		for _, eventType := range []string{"invoice.paid", "charge.success", "charge.completed", "push", "orders/create",
			"app_mention", "meeting.started", "whatsapp_business_account", "ENTITLEMENT_CREATE", "user.created"} {
			source.Handle(eventType, func(_ context.Context, e hookeep.Event) error {
				if got == nil {
					t.Error("a handler ran")
					return nil
				}
				*got = want{e.Type, e.Key}
				return nil
			})
		}
		source.ServeHTTP(w, r)
	})
	body, _ := io.ReadAll(w.Result().Body)
	return w.Code, w.Header(), string(body)
}

func TestSetupRequests(t *testing.T) {
	const (
		slackBody = `{"type":"url_verification","challenge":"abc123"}`
		slackSig  = "095b971159a56cb6e16ac952c7e523d843a5d1f996dcbeb6a8fb5085dd933644"
		zoomCheck = `{"event":"endpoint.url_validation","event_ts":1700000000000,"payload":{"plainToken":"abc123"}}`
		zoomSig   = "3f86d7af181e2b163f2b596ca1cbe6f95a418734dacda4854e78db4f01dfe8fa"
		pingSig   = "8389d23c48e5450fc47a0824cdbf6ecf814a8209108c98273be5368ab856c6082ff66a5fbbd1de66370bd08f99de6a2ba9de27fd49d7df2fc9dd31710430c407"
		badSig    = "0000000000000000000000000000000000000000000000000000000000000000"
		metaQuery = "/?hub.mode=subscribe&hub.verify_token=token&hub.challenge="
	)
	post := func(h http.Header, body string) *http.Request { return request(http.MethodPost, "/", h, body) }
	get := func(target string) *http.Request { return request(http.MethodGet, target, http.Header{}, "") }
	tests := []struct {
		name        string
		config      hookeep.SourceConfig
		request     *http.Request
		status      int
		contentType string
		body        string
	}{
		{"Slack", Slack("secret"), post(slack(slackSig), slackBody), 200, "text/plain; charset=utf-8", "abc123"},
		{"Slack, forged", Slack("secret"), post(slack(badSig), slackBody), 401, "", ""},
		{"Slack, message about the app", Slack("secret"),
			post(slack("1289a9d07b20b4f431b6f504be7d6350859b6e10fd7e7066a126b5b402c73741"), `{"type":"app_rate_limited"}`), 200, "", ""},
		{"Zoom", Zoom("secret"), post(zoom(zoomSig), zoomCheck), 200, "application/json",
			`{"encryptedToken":"5ae5ac802a1a5c94fb683e1bfa121f9f700a26995213ff2fc1c503eb43ec71c6","plainToken":"abc123"}`},
		// Answering this would let anyone have text signed with the secret.
		{"Zoom, forged", Zoom("secret"), post(zoom(badSig), zoomCheck), 401, "", ""},
		{"Zoom, no signature", Zoom("secret"), post(http.Header{}, zoomCheck), 401, "", ""},
		{"Discord", Discord(discordKey), post(discord(pingSig), `{"version":1,"type":0}`), 204, "", ""},
		{"Discord, forged", Discord(discordKey), post(discord(badSig+badSig), `{"version":1,"type":0}`), 401, "", ""},
		{"Meta", Meta("secret", "token"), get(metaQuery + "1158201444"), 200, "text/plain; charset=utf-8", "1158201444"},
		{"Meta, HTML is sent as text", Meta("secret", "token"), get(metaQuery + "%3Cscript%3E"), 200, "text/plain; charset=utf-8", "<script>"},
		{"Meta, wrong token", Meta("secret", "other"), get(metaQuery + "1"), 401, "", ""},
		{"Meta, no token", Meta("secret", "token"), get("/?hub.mode=subscribe&hub.challenge=1"), 401, "", ""},
		{"Meta, wrong mode", Meta("secret", "token"), get("/?hub.mode=x&hub.verify_token=token&hub.challenge=1"), 401, "", ""},
		{"Stripe has no GET", Stripe("secret"), get(metaQuery + "1"), 405, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, h, body := send(t, tt.config, 0, tt.request, nil)
			if status != tt.status {
				t.Fatalf("status = %d, want %d", status, tt.status)
			}
			if status >= 400 {
				if strings.Contains(body, "abc123") || strings.Contains(body, "Token") {
					t.Errorf("a rejected request got a reply: %q", body)
				}
				return
			}
			if body != tt.body || h.Get("Content-Type") != tt.contentType {
				t.Errorf("got %q as %q, want %q as %q", body, h.Get("Content-Type"), tt.body, tt.contentType)
			}
			if body != "" && h.Get("X-Content-Type-Options") != "nosniff" {
				t.Error("nosniff is not set")
			}
		})
	}
}

func TestOldRequests(t *testing.T) {
	slackEvent := func() *http.Request {
		return request(http.MethodPost, "/", slack("088cbd40ad55f4be07cc68b6ec2cb2b8e067941fa6130c2a0d89bce6c6ae5932"),
			`{"type":"event_callback","event_id":"Ev1","event":{"type":"app_mention"}}`)
	}
	zoomEvent := func() *http.Request {
		return request(http.MethodPost, "/", zoom("ae8dde93726b18f1aede706b277086372eedf10f0074071e7e2ff2158d34fb51"), zoomBody)
	}
	for _, tt := range []struct {
		name    string
		config  hookeep.SourceConfig
		request *http.Request
		after   time.Duration
		status  int
	}{
		{"Slack, 5 minutes", Slack("secret"), slackEvent(), 5 * time.Minute, 200},
		{"Slack, 6 minutes", Slack("secret"), slackEvent(), 6 * time.Minute, 401},
		{"Zoom, 5 minutes", Zoom("secret"), zoomEvent(), 5 * time.Minute, 200},
		{"Zoom, 6 minutes", Zoom("secret"), zoomEvent(), 6 * time.Minute, 401},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if status, _, _ := send(t, tt.config, tt.after, tt.request, &want{}); status != tt.status {
				t.Errorf("status = %d, want %d", status, tt.status)
			}
		})
	}
}

func TestMissingSecrets(t *testing.T) {
	for name, config := range map[string]hookeep.SourceConfig{
		"Stripe": Stripe(""), "Paystack": Paystack(""), "PaystackDeprecated": PaystackDeprecated(""),
		"Flutterwave": Flutterwave(""), "FlutterwaveV3": FlutterwaveV3(""), "GitHub": GitHub(""),
		"Shopify": Shopify(""), "Slack": Slack(""), "Zoom": Zoom(""), "Discord": Discord(""),
		"Meta, app secret": Meta("", "token"), "Meta, verify token": Meta("secret", ""),
		"StandardWebhooks": StandardWebhooks("a", ""), "Svix": Svix("a", "whsec_"),
		"StandardWebhooks, not base64": StandardWebhooks("a", "whsec_!"), "second Stripe secret": Stripe("a", ""), "OPay": OPay(""), "second OPay secret": OPay("a", ""),
		"MpesaExpress": MpesaExpress(""), "MpesaExpress, short": MpesaExpress("secret"),
	} {
		keeper, err := hookeep.New(hookeep.Config{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := keeper.Source(config); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestPrintingHidesSecrets(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	type app struct{ config hookeep.SourceConfig }
	for _, config := range []hookeep.SourceConfig{
		Stripe(secret, secret), Paystack(secret), PaystackDeprecated(secret), Flutterwave(secret), FlutterwaveV3(secret),
		OPay(secret, secret), MpesaExpress(secret), GitHub(secret), Shopify(secret), Slack(secret), Zoom(secret),
		Meta(secret, secret), StandardWebhooks("a", secret), Svix("b", secret),
	} {
		keeper, err := hookeep.New(hookeep.Config{})
		if err != nil {
			t.Fatal(err)
		}
		source, err := keeper.Source(config)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		for _, value := range []any{config, config.Verifier, source, app{config}} {
			fmt.Fprintf(&out, "%v %+v %#v", value, value, value)
			slog.New(slog.NewTextHandler(&out, nil)).Info("text", "value", value)
		}
		if strings.Contains(out.String(), secret) {
			t.Errorf("%s: printing shows the secret", config.Name)
		}
	}
}

func TestMetaSaysWhatIsMissing(t *testing.T) {
	keeper, err := hookeep.New(hookeep.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for want, config := range map[string]hookeep.SourceConfig{
		"app secret": Meta("", "token"), "verify token": Meta("secret", "token\n"),
	} {
		if _, err := keeper.Source(config); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want it to name the %s", err, want)
		}
	}
}

// GitHub can send webhooks as web forms, which handlers wouldn't understand.
func TestGitHubForm(t *testing.T) {
	var logs strings.Builder
	config := GitHub("secret")
	keeper, err := hookeep.New(hookeep.Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	source, err := keeper.Source(config)
	if err != nil {
		t.Fatal(err)
	}
	source.Handle("push", func(context.Context, hookeep.Event) error {
		t.Error("the handler got a form")
		return nil
	})
	for _, event := range []string{"push", "ping"} { // Also if it has no handler.
		r := hookeeptest.NewRequest(t, config, "/", "payload=%7B%7D")
		r.Header.Set("X-GitHub-Event", event)
		r.Header.Set("X-GitHub-Delivery", "1")
		w := httptest.NewRecorder()
		if source.ServeHTTP(w, r); w.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", event, w.Code)
		}
	}
	if !strings.Contains(logs.String(), "application/json") {
		t.Errorf("the log doesn't say what to change: %s", &logs)
	}
}

// Slack's message about rate limits has no event_id.
func TestSlackRateLimited(t *testing.T) {
	config := Slack("secret")
	sample := func(name, minute string) hookeeptest.Sample {
		body := `{"token":"x","type":"app_rate_limited","team_id":"T1","minute_rate_limited":` + minute + `,"api_app_id":"A1"}`
		return hookeeptest.Sample{
			Name: name, Body: []byte(body), SentAt: time.Now(),
			Header: hookeeptest.NewRequest(t, config, "/", body).Header,
		}
	}
	hookeeptest.Check(t, config, sample("first", "1518467820"), sample("a minute later", "1518467880"), sample("first, resent", "1518467820"))
}

func TestShopifyShop(t *testing.T) {
	config := Shopify("secret")
	keeper, err := hookeep.New(hookeep.Config{})
	if err != nil {
		t.Fatal(err)
	}
	source, err := keeper.Source(config)
	if err != nil {
		t.Fatal(err)
	}
	var shop string
	source.Handle("orders/create", func(_ context.Context, e hookeep.Event) error {
		shop = e.Header.Get("X-Shopify-Shop-Domain")
		return nil
	})
	r := hookeeptest.NewRequest(t, config, "/", `{}`)
	r.Header.Set("X-Shopify-Topic", "orders/create")
	r.Header.Set("X-Shopify-Webhook-Id", "1")
	r.Header.Set("X-Shopify-Shop-Domain", "a.myshopify.com")
	source.ServeHTTP(httptest.NewRecorder(), r)
	if shop != "a.myshopify.com" {
		t.Errorf("shop = %q", shop)
	}
}

// Both providers send webhooks over the default limit.
func TestLargeWebhooks(t *testing.T) {
	for _, tt := range []struct {
		config hookeep.SourceConfig
		size   int
		status int
	}{
		{GitHub("secret"), 25_000_000, 200}, {GitHub("secret"), 27_000_000, 413},
		{Meta("secret", "token"), 3_000_000, 200}, {Meta("secret", "token"), 4_000_000, 413},
		{Stripe("secret"), 2_000_000, 413},
	} {
		keeper, err := hookeep.New(hookeep.Config{Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		source, err := keeper.Source(tt.config)
		if err != nil {
			t.Fatal(err)
		}
		r := hookeeptest.NewRequest(t, tt.config, "/", `{"object":"x","filler":"`+strings.Repeat("a", tt.size-25)+`"}`)
		r.Header.Set("X-GitHub-Event", "push")
		w := httptest.NewRecorder()
		if source.ServeHTTP(w, r); w.Code != tt.status {
			t.Errorf("%s, %d bytes: status = %d, want %d", tt.config.Name, tt.size, w.Code, tt.status)
		}
	}
}

// The Paystack-Signature changes when an event is resent, but the key must not.
func TestPaystackResent(t *testing.T) {
	hookeeptest.Check(t, Paystack("whsec_test"),
		hookeeptest.Sample{Name: "charge 1", Body: []byte(paystackBody), SentAt: time.Unix(signedAt, 0),
			Header: header("Paystack-Signature", "t=1700000000,v1=7da2a32d899e69fbb68d17bca48f1bab3d02ef4ffe250a4627e3eb0c689e94956b7a396e6365d43298177c401d2e0a5c7a2b42e35a7c53deddf61d6d952d715f")},
		hookeeptest.Sample{Name: "charge 1, resent an hour later", Body: []byte(paystackBody), SentAt: time.Unix(signedAt+3600, 0),
			Header: header("Paystack-Signature", "t=1700003600,v1=3305c85330fb4f804fb9144f5e815f2ec27e6e86f91f1e799a30b2133bcc3c75c27b34dbc721f631311523dc1b9aa2cb374cb6a0c1cc51ffba6e5d2e8222d6a7")},
		hookeeptest.Sample{Name: "charge 2", Body: []byte(paystackBody2), SentAt: time.Unix(signedAt+60, 0),
			Header: header("Paystack-Signature", "t=1700000060,v1=dc0974a4e60322a56e7fd9380c0a27a42ef9b2b4dc5d74aff2904d89f6b83d7181ae6eb14f9e4e47fde63b5f162c37dec115f0dd0ad4658156a7259f0a7f2844")},
	)
}

// The two Paystack charges and the two Flutterwave statuses must not clash.
func TestKeysAreDistinct(t *testing.T) {
	hookeeptest.Check(t, PaystackDeprecated("test-api-key"),
		hookeeptest.Sample{Name: "first", Body: []byte(paystackBody),
			Header: header("X-Paystack-Signature", "8fb9291b17f1fc062f68e0a663e9913449fcce3fefc08f69bf50c82224da5b40d3eeea62b6045fa31c085b39090f6bc5f2e7fe5f6230814997936da63d479c64")},
		hookeeptest.Sample{Name: "second", Body: []byte(paystackBody2),
			Header: header("X-Paystack-Signature", "92fa36b20a39accd89a4c6b47dd2369b43a70394c1bc9b9fde729e7bc527ad3c8f2fb21d16a75d247c1afb7134acc7916aa6344194069f039a5b3805330468b8")},
	)
	h := header("verif-hash", "test-hash")
	hookeeptest.Check(t, FlutterwaveV3("test-hash"),
		hookeeptest.Sample{Name: "failed", Header: h, Body: []byte(`{"event":"charge.completed","data":{"id":1,"status":"failed"}}`)},
		hookeeptest.Sample{Name: "successful", Header: h, Body: []byte(`{"event":"charge.completed","data":{"id":1,"status":"successful"}}`)},
	)
}
