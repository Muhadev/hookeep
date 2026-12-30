package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/muhadev/hookeep/hookeeptest"
)

// The bodies follow Paystack's docs, and the signatures come from the openssl
// command. They are not recorded from Paystack.
const (
	charge1 = `{"event":"charge.success","data":{"id":302961,"reference":"ref_1","status":"success"}}`
	charge2 = `{"event":"charge.success","data":{"id":302962,"reference":"ref_2","status":"success"}}`
)

func TestPaystackConfig(t *testing.T) {
	signed := func(value string) http.Header { return http.Header{"Paystack-Signature": {value}} }
	hookeeptest.Check(t, paystackConfig("whsec_test", "test-api-key"),
		hookeeptest.Sample{
			Name:   "charge 1",
			Header: signed("t=1700000000,v1=7da2a32d899e69fbb68d17bca48f1bab3d02ef4ffe250a4627e3eb0c689e94956b7a396e6365d43298177c401d2e0a5c7a2b42e35a7c53deddf61d6d952d715f"),
			Body:   []byte(charge1),
			SentAt: time.Unix(1700000000, 0),
		},
		hookeeptest.Sample{
			Name:   "charge 1, resent an hour later",
			Header: signed("t=1700003600,v1=3305c85330fb4f804fb9144f5e815f2ec27e6e86f91f1e799a30b2133bcc3c75c27b34dbc721f631311523dc1b9aa2cb374cb6a0c1cc51ffba6e5d2e8222d6a7"),
			Body:   []byte(charge1),
			SentAt: time.Unix(1700003600, 0),
		},
		hookeeptest.Sample{
			Name:   "charge 2",
			Header: signed("t=1700000060,v1=dc0974a4e60322a56e7fd9380c0a27a42ef9b2b4dc5d74aff2904d89f6b83d7181ae6eb14f9e4e47fde63b5f162c37dec115f0dd0ad4658156a7259f0a7f2844"),
			Body:   []byte(charge2),
			SentAt: time.Unix(1700000060, 0),
		},
	)
}

func TestPaystackConfigWithDeprecatedSignature(t *testing.T) {
	signed := func(value string) http.Header { return http.Header{"X-Paystack-Signature": {value}} }
	hookeeptest.Check(t, paystackConfig("", "test-api-key"),
		hookeeptest.Sample{
			Name:   "charge 1",
			Header: signed("8fb9291b17f1fc062f68e0a663e9913449fcce3fefc08f69bf50c82224da5b40d3eeea62b6045fa31c085b39090f6bc5f2e7fe5f6230814997936da63d479c64"),
			Body:   []byte(charge1),
		},
		hookeeptest.Sample{
			Name:   "charge 2",
			Header: signed("92fa36b20a39accd89a4c6b47dd2369b43a70394c1bc9b9fde729e7bc527ad3c8f2fb21d16a75d247c1afb7134acc7916aa6344194069f039a5b3805330468b8"),
			Body:   []byte(charge2),
		},
	)
}
