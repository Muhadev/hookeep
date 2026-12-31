package hookeep

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/muhadev/hookeep/internal/testsign"
)

// Only packages in this module can reach this, so an app can't use a verifier
// to sign requests by accident. Apps use hookeeptest.NewRequest.
func init() { testsign.Core = signTest }

// signTest signs a request the way the provider would, with the first secret.
func signTest(verifier any, r *testsign.Request) error {
	if err := validate(verifier); err != nil {
		return err
	}
	timestamp := strconv.FormatInt(r.Time.Unix(), 10)
	switch v := verifier.(type) {
	case testsign.Signer:
		return v.SignTest(r)
	case HMAC:
		sum := signHMAC(v.Algorithm, v.Secrets, v.Timestamp.signTest(r, timestamp), r.Body)
		r.Header.Set(v.Header, v.Prefix+v.Encoding.encode(sum))
	case TimestampedHMAC:
		sum := signHMAC(v.Algorithm, v.Secrets, timestamp+".", r.Body)
		r.Header.Set(v.Header, "t="+timestamp+",v1="+hex.EncodeToString(sum))
	case StandardWebhooks:
		keys, err := v.keys()
		if err != nil {
			return err
		}
		prefix := v.HeaderPrefix
		if prefix == "" {
			prefix = "webhook-"
		}
		// The same body gets the same ID, as if the provider had resent it.
		hash := sha256.Sum256(r.Body)
		id := "msg_" + hex.EncodeToString(hash[:12])
		sum := signHMAC(SHA256, keys, id+"."+timestamp+".", r.Body)
		r.Header.Set(prefix+"id", id)
		r.Header.Set(prefix+"timestamp", timestamp)
		r.Header.Set(prefix+"signature", "v1,"+base64.StdEncoding.EncodeToString(sum))
	case Ed25519:
		key := r.PrivateKey(v.PublicKeys[0])
		if key == nil {
			return failure("no private key: create the public key with hookeeptest.Ed25519Key")
		}
		message := append([]byte(v.Timestamp.signTest(r, timestamp)), r.Body...)
		r.Header.Set(v.Header, hex.EncodeToString(ed25519.Sign(key, message)))
	case SharedSecret:
		r.Header.Set(v.Header, v.Secrets.values[0])
	case URLSecret:
		r.URL.Path = strings.TrimSuffix(r.URL.Path, "/") + "/" + v.Secrets.values[0]
	default:
		return failure("it isn't one of hookeep's own verifiers, so sign the request yourself")
	}
	return nil
}

func signHMAC(algorithm Algorithm, secrets Secrets, before string, body []byte) []byte {
	mac := hmac.New(algorithm.new(), []byte(secrets.values[0]))
	mac.Write([]byte(before))
	mac.Write(body)
	return mac.Sum(nil)
}

// signTest sets the timestamp header and returns the text signed before the
// body.
func (t Timestamp) signTest(r *testsign.Request, timestamp string) string {
	if t == (Timestamp{}) {
		return ""
	}
	r.Header.Set(t.Header, timestamp)
	return strings.Replace(t.Format, timestampPlaceholder, timestamp, 1)
}

func (e Encoding) encode(b []byte) string {
	if e == Base64 {
		return base64.StdEncoding.EncodeToString(b)
	}
	return hex.EncodeToString(b)
}
