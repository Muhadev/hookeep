package providers

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"strings"

	"github.com/muhadev/hookeep"
	"github.com/muhadev/hookeep/internal/testsign"
)

// OPay receives OPay payment callbacks, which have a "sha512" field in the
// body. The secret is the merchant's secret key, which OPay's docs also call
// the private key. The event type is usually "transaction-status", for failed
// payments as well as successful ones.
//
// OPay signs only the amount, currency, reference, refunded, status, timestamp,
// token and transactionId fields. ANYTHING ELSE in the body, such as the event
// type, could have been changed. Nor is it documented what the timestamp means,
// so a captured callback stays valid. Before giving value, look the payment up
// through OPay's API and check its status, amount and currency.
//
// The key combines the transaction ID, status and refunded flag, so a second
// refund of one payment looks like a copy of the first.
//
// OPay also documents a newer kind of callback, with the signature in a header.
// It isn't supported yet, and is rejected.
func OPay(secretKey string, others ...string) hookeep.SourceConfig {
	return hookeep.SourceConfig{
		Name: "opay",
		Verifier: opayVerifier{
			startupCheck: startupCheck{Header: "none", Secrets: hookeep.NewSecrets(secretKey, others...)},
			secrets:      func() []string { return append([]string{secretKey}, others...) },
		},
		Type: hookeep.FromJSON("type"),
		Key: hookeep.ExtractorFunc(func(r hookeep.Request) (string, error) {
			_, p, err := parseOPay(r.Body)
			if err != nil {
				return "", err
			}
			paid := "paid"
			if p.refunded {
				paid = "refunded"
			}
			return p.transactionID + ":" + p.status + ":" + paid, nil
		}),
	}
}

// startupCheck gives a verifier the core's check for missing secrets, which
// stops the app at startup.
type startupCheck = hookeep.SharedSecret

type opayVerifier struct {
	startupCheck
	secrets func() []string // A function, so that printing it shows nothing.
}

func (v opayVerifier) Verify(_ context.Context, r hookeep.Request) error {
	signature, p, err := parseOPay(r.Body)
	if err != nil {
		return err
	}
	matched := false
	for _, secret := range v.secrets() {
		if strings.TrimSpace(secret) == "" {
			return errors.New("empty secret")
		}
		if hmac.Equal(p.sign(secret), signature) {
			matched = true
		}
	}
	if !matched {
		return errors.New("signature doesn't match")
	}
	return nil
}

// SignTest implements [testsign.Signer]. It adds the signature to the body.
func (v opayVerifier) SignTest(r *testsign.Request) error {
	envelope, err := uniqueFields(r.Body)
	if err != nil {
		return err
	}
	p, err := parseOPayPayload(envelope["payload"])
	if err != nil {
		return err
	}
	if envelope["sha512"], err = json.Marshal(hex.EncodeToString(p.sign(v.secrets()[0]))); err != nil {
		return err
	}
	r.Body, err = json.Marshal(envelope)
	return err
}

// opayPayment holds the fields that OPay signs.
type opayPayment struct {
	amount, currency, reference, status, timestamp, token, transactionID string
	refunded                                                             bool
}

func (p opayPayment) sign(secret string) []byte {
	refunded := "f"
	if p.refunded {
		refunded = "t"
	}
	mac := hmac.New(func() hash.Hash { return sha3.New512() }, []byte(secret))
	fmt.Fprintf(mac, `{Amount:"%s",Currency:"%s",Reference:"%s",Refunded:%s,Status:"%s",Timestamp:"%s",Token:"%s",TransactionID:"%s"}`,
		p.amount, p.currency, p.reference, refunded, p.status, p.timestamp, p.token, p.transactionID)
	return mac.Sum(nil)
}

// parseOPay reads the signature and the signed fields. OPay signs values
// instead of the raw body, so this refuses any body that the app's own parser
// could read differently.
func parseOPay(body []byte) (signature []byte, p opayPayment, err error) {
	envelope, err := uniqueFields(body)
	if err != nil {
		return nil, p, err
	}
	encoded, err := opayText(envelope, "sha512")
	if err != nil {
		return nil, p, err
	}
	if signature, err = hex.DecodeString(encoded); err != nil {
		return nil, p, errors.New("signature is not hex")
	}
	p, err = parseOPayPayload(envelope["payload"])
	return signature, p, err
}

func parseOPayPayload(raw json.RawMessage) (p opayPayment, err error) {
	payload, err := uniqueFields(raw)
	if err != nil {
		return p, err
	}
	for name, field := range map[string]*string{
		"amount": &p.amount, "currency": &p.currency, "reference": &p.reference,
		"status": &p.status, "timestamp": &p.timestamp, "transactionId": &p.transactionID,
	} {
		if *field, err = opayText(payload, name); err != nil {
			return p, err
		}
	}
	// The token is often null or missing, and is then signed as empty text.
	if raw := payload["token"]; len(raw) > 0 && string(raw) != "null" && string(raw) != `""` {
		if p.token, err = opayText(payload, "token"); err != nil {
			return p, err
		}
	}
	switch string(payload["refunded"]) {
	case "true":
		p.refunded = true
	case "false":
	default:
		return p, errors.New("refunded is not true or false")
	}
	return p, nil
}

// opayText reads a string that isn't empty. It refuses quotes, which OPay's
// signed text doesn't escape: they would let one value pass for two.
func opayText(object map[string]json.RawMessage, name string) (string, error) {
	var value *string
	if err := json.Unmarshal(object[name], &value); err != nil || value == nil || *value == "" {
		return "", fmt.Errorf("%s is missing or not text", name)
	}
	if strings.ContainsAny(*value, "\"\\\uFFFD") {
		return "", fmt.Errorf("%s has characters that aren't allowed", name)
	}
	return *value, nil
}

// uniqueFields reads a JSON object, and refuses names that differ only in
// letter case. Go's decoder treats those as one field and keeps the last, so
// {"amount":"1","Amount":"999"} could be verified as 1 and then read as 999.
func uniqueFields(data []byte) (map[string]json.RawMessage, error) {
	errShape := errors.New("body is not JSON of the expected shape")
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, errShape
	}
	fields := map[string]json.RawMessage{}
	seen := map[string]bool{}
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return nil, errShape
		}
		name, ok := token.(string)
		if !ok {
			return nil, errShape
		}
		// Upper and then lower case also catches letters such as the long s,
		// which Go's decoder treats as an s.
		folded := strings.ToLower(strings.ToUpper(name))
		if seen[folded] {
			return nil, errors.New("a field appears more than once")
		}
		seen[folded] = true
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, errShape
		}
		fields[name] = value
	}
	if _, err := d.Token(); err != nil || !json.Valid(data) {
		return nil, errShape
	}
	return fields, nil
}
