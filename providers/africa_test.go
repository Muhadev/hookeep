package providers

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/muhadev/hookeep"
	"github.com/muhadev/hookeep/hookeeptest"
)

const (
	opaySig       = "9ee964a9d7583e311d71136220f6861459cf6dd3e82181f85943d924d8c42ddab70ccc253f3c753c3a56255a33f7f3d3c348256d3c8322649522a7f00f0face6"
	opayRefundSig = "72c82c26bcfeba807ca8637fb924a1f109fd207885a287f6f295027386f09c7d29e70549cda62deed37713aacce2475ce506bf8d10a2e363f2dfeadaf2525bdd"
	opayPayload   = `"amount":"30000","channel":"Web","country":"NG","currency":"NGN","reference":"ref_1","refunded":false,"status":"SUCCESS","timestamp":"2022-05-07T06:20:46Z","token":null,"transactionId":"220507145660712931829"`
	opayRefund    = `"amount":"30000","currency":"NGN","reference":"ref_1","refunded":true,"status":"SUCCESS","timestamp":"2022-05-08T06:20:46Z","token":"tok_1","transactionId":"220507145660712931829"`
)

func opayBody(payload, signature string) []byte {
	return []byte(`{"payload":{` + payload + `},"sha512":"` + signature + `","type":"transaction-status"}`)
}

// The signatures come from the openssl command, over the text that OPay's
// documentation describes.
func TestOPay(t *testing.T) {
	hookeeptest.Check(t, OPay("new", "secret"),
		hookeeptest.Sample{Name: "paid", Body: opayBody(opayPayload, opaySig)},
		hookeeptest.Sample{Name: "paid, resent", Body: opayBody(opayPayload, opaySig)},
		hookeeptest.Sample{Name: "refunded", Body: opayBody(opayRefund, opayRefundSig)},
	)
	key, err := OPay("secret").Key.Extract(hookeep.Request{Body: opayBody(opayPayload, opaySig)})
	if key != "220507145660712931829:SUCCESS:paid" || err != nil {
		t.Errorf("key = %q, %v", key, err)
	}

	change := func(old, new string) []byte {
		if !strings.Contains(opayPayload, old) {
			t.Fatalf("no %s in the payload", old)
		}
		return opayBody(strings.Replace(opayPayload, old, new, 1), opaySig)
	}
	rejected := map[string][]byte{
		"changed amount":      change(`"30000"`, `"30001"`),
		"changed currency":    change(`"NGN"`, `"USD"`),
		"changed reference":   change(`"ref_1"`, `"ref_2"`),
		"changed refunded":    change(`false`, `true`),
		"changed status":      change(`"SUCCESS"`, `"FAIL"`),
		"changed time":        change(`06:20:46`, `06:20:47`),
		"changed token":       change(`null`, `"tok"`),
		"changed transaction": change(`931829`, `931828`),
		"refunded missing":    change(`"refunded":false,`, ``),
		"amount is a number":  change(`"30000"`, `30000`),
		// Go's decoder would give these amounts to a handler.
		"amount twice":              change(`"channel"`, `"amount":"999999","channel"`),
		"Amount in another case":    change(`"channel"`, `"AMOUNT":"999999","channel"`),
		"status with a long s":      change(`"channel"`, `"ſtatus":"FAIL","channel"`),
		"second payload":            []byte(strings.Replace(string(opayBody(opayPayload, opaySig)), `"type"`, `"Payload":{"amount":"999999"},"type"`, 1)),
		"more after the body":       append(opayBody(opayPayload, opaySig), `{}`...),
		"no signature":              opayBody(opayPayload, ""),
		"signature isn't hex":       opayBody(opayPayload, "zz"),
		"wrong signature":           opayBody(opayPayload, opayRefundSig),
		"not JSON":                  []byte("x"),
		"empty":                     nil,
		"payload is not an object":  []byte(`{"payload":"x","sha512":"` + opaySig + `","type":"transaction-status"}`),
		"quotes that hide a status": opayBody(`"amount":"1","currency":"NGN","reference":"a","refunded":false,"status":"x\",Status:\"y","timestamp":"2022-05-07T06:20:46Z","token":"","transactionId":"2"`, "9a6f27c46fe35b8517180f70c636ae4bffefdbc402328dc40af867b076b88d21fe56094d56724fa1e9fa44503d46a06ed0af3deba59d89af062408daecf35b0e"),
	}
	for name, body := range rejected {
		if OPay("secret").Verifier.Verify(t.Context(), hookeep.Request{Body: body}) == nil {
			t.Errorf("accepted a callback with: %s", name)
		}
	}
	// The core checks this at startup too, but a verifier must be safe alone.
	// This signature was made with an empty secret, as an attacker would.
	const emptySig = "48d8aecc0939e7354a2131f24643e02660f77174c998505244dce7cf6acf5436dc489a93749d1de7b8d4f91663779e102b5a33189ac7a9267e0dd56b8b1f2faa"
	if OPay("").Verifier.Verify(t.Context(), hookeep.Request{Body: opayBody(opayPayload, emptySig)}) == nil {
		t.Error("accepted a callback without a secret")
	}
}

const urlSecret = "0123456789abcdef0123456789abcdef"

func TestMpesaExpress(t *testing.T) {
	callback := func(id, code string) []byte {
		return []byte(`{"Body":{"stkCallback":{"MerchantRequestID":"29115-34620561-1","CheckoutRequestID":"` + id + `","ResultCode":` + code + `,"ResultDesc":"x"}}}`)
	}
	const path = "/webhooks/mobile/" + urlSecret
	hookeeptest.Check(t, MpesaExpress(urlSecret),
		hookeeptest.Sample{Name: "paid", Path: path, Body: callback("ws_CO_1", "0")},
		hookeeptest.Sample{Name: "cancelled", Path: path, Body: callback("ws_CO_2", "1032")},
		hookeeptest.Sample{Name: "same payment, other result", Path: path, Body: callback("ws_CO_1", "1032")},
	)
	for name, target := range map[string]string{
		"no secret":        "/webhooks/mobile/",
		"wrong secret":     path[:len(path)-1] + "0",
		"secret and slash": path + "/",
		"secret in query":  "/webhooks/mobile/?" + urlSecret,
	} {
		code, _, _ := send(t, MpesaExpress(urlSecret), 0, request(http.MethodPost, target, http.Header{}, string(callback("ws_CO_1", "0"))), nil)
		if code != http.StatusUnauthorized {
			t.Errorf("%s: status = %d, want 401", name, code)
		}
	}
	for _, body := range []string{`{}`, `{"TransID":"1"}`} {
		code, _, _ := send(t, MpesaExpress(urlSecret), 0, request(http.MethodPost, path, http.Header{}, body), nil)
		if code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", body, code)
		}
	}
}

// These events have no data.id, or can happen more than once for one object.
func TestPaystackEvents(t *testing.T) {
	sample := func(name, signature, body string) hookeeptest.Sample {
		return hookeeptest.Sample{Name: name, Header: header("X-Paystack-Signature", signature), Body: []byte(body)}
	}
	hookeeptest.Check(t, PaystackDeprecated("test-api-key"),
		sample("refund 1", "ec04b662d916d4be63a0fa479ca896eac1b047039a3cd67e5158a5b1f0eb10800accbacb02ade277bba86974edb8d63ac07ecb957224cb9b4ea230ab0a071035",
			`{"event":"refund.processed","data":{"status":"processed","transaction_reference":"ref_1","refund_reference":"132013318360","amount":"10000"}}`),
		sample("refund 2 of the same payment", "0ef01c13fada40aed04ea34866e9a7885fdc42d714b589eeab37021d631096271ea4f09d61260e68d68878e276dd8ec6f8a88507de63000b451751a8d1d519eb",
			`{"event":"refund.processed","data":{"status":"processed","transaction_reference":"ref_1","refund_reference":"132013318361","amount":"10000"}}`),
		sample("subscription", "05076ace1fb5c9ca052e663e59295256ddf31b17841e88e4c21f96d19a2acda8d0fc94177526b384560d585244c4af1811e2c0516d38df8e1cff8e4197ad3953",
			`{"event":"subscription.create","data":{"status":"active","subscription_code":"SUB_1"}}`),
		sample("expiring cards", "20c3e72ca6d469639dc4069838d64a2691dda9188db8174516e5a04d38fd9e506f3493091f8543bcdb67b80b472d85bbc1da4d3470e28a086384e0ccb32fec49",
			`{"event":"subscription.expiring_cards","data":[{"subscription":{"id":1,"subscription_code":"SUB_1"}}]}`),
		sample("reminder 1", "4ad338c436a2644cadea24815f5258e608f26b36dc6b8a23c26d6586cecddf32cf39b028b28cb53dc1fb7b66fc6602c3d4dc109b56a33b175a4921ee8b1837bf",
			`{"event":"charge.dispute.remind","data":{"id":7,"status":"pending","updatedAt":"2026-01-01"}}`),
		sample("reminder 2 of the same dispute", "9be7a21f6783dd5d83964793379853c6300eb0dd95e49a44b25117bf0b35be522c2d8fedcff8c6ba9f003276ec4c7fc153cebb9d7ca068c88447822fcc39816c",
			`{"event":"charge.dispute.remind","data":{"id":7,"status":"pending","updatedAt":"2026-01-02"}}`),
	)
}

func TestFlutterwaveV3Events(t *testing.T) {
	sample := func(name, body string) hookeeptest.Sample {
		return hookeeptest.Sample{Name: name, Header: header("verif-hash", "test-hash"), Body: []byte(body), SentAt: time.Time{}}
	}
	config := FlutterwaveV3("test-hash")
	hookeeptest.Check(t, config,
		sample("transfer", `{"event":"transfer.completed","data":{"id":33286,"status":"SUCCESSFUL"}}`),
		sample("cancelled 1", `{"event":"subscription.cancelled","data":{"status":"deactivated","plan":{"id":1}}}`),
		sample("cancelled 2", `{"event":"subscription.cancelled","data":{"status":"deactivated","plan":{"id":2}}}`),
		sample("refund", `{"id":1,"AmountRefunded":100,"status":"completed","FlwRef":"a"}`),
	)
	for body, want := range map[string]string{
		`{"id":1,"AmountRefunded":100}`: FlutterwaveOther,
		`{"event":""}`:                  "", // Present but unusable: rejected.
		`{"event":null}`:                "",
		`{"event":{}}`:                  "",
		`{}`:                            "",
		`[]`:                            "",
	} {
		if got, _ := config.Type.Extract(hookeep.Request{Body: []byte(body)}); got != want {
			t.Errorf("%s: type = %q, want %q", body, got, want)
		}
	}
}

func FuzzOPay(f *testing.F) {
	f.Add(opayBody(opayPayload, opaySig))
	f.Fuzz(func(t *testing.T, body []byte) {
		// Must not panic, and must never accept another amount.
		if OPay("secret").Verifier.Verify(t.Context(), hookeep.Request{Body: body}) == nil {
			if _, p, err := parseOPay(body); err != nil || p.amount != "30000" || p.status != "SUCCESS" {
				t.Errorf("accepted %s", body)
			}
		}
	})
}
