package main

import (
	"net/http"
	"testing"

	"github.com/muhadev/hookeep/hookeeptest"
)

// The bodies follow Flutterwave's docs, and the signatures come from the
// openssl command. They are not recorded from Flutterwave.

func TestV4Config(t *testing.T) {
	hookeeptest.Check(t, v4Config("test-hash"),
		hookeeptest.Sample{
			Name:   "ID called webhook_id",
			Header: http.Header{"flutterwave-signature": {"p7C3KX3rtbQ0/Y0lcBICP3UqJI8yk5Rw+jJaL9hrPTs="}},
			Body:   []byte(`{"webhook_id":"wbk_1","timestamp":1700000000000,"type":"charge.completed","data":{"id":"chg_1","status":"succeeded"}}`),
		},
		hookeeptest.Sample{
			Name:   "ID called id",
			Header: http.Header{"flutterwave-signature": {"IalGFNcG9eevsQ6xY2mTJzIE055+3OvwfFi/lEAAxbg="}},
			Body:   []byte(`{"id":"wbk_2","timestamp":1700000000000,"type":"charge.completed","data":{"id":"chg_2","status":"failed"}}`),
		},
	)
}

func TestV3Config(t *testing.T) {
	header := http.Header{"verif-hash": {"test-hash"}}
	hookeeptest.Check(t, v3Config("test-hash"),
		hookeeptest.Sample{
			Name:   "failed",
			Header: header,
			Body:   []byte(`{"event":"charge.completed","data":{"id":285959875,"tx_ref":"ref_1","status":"failed"}}`),
		},
		hookeeptest.Sample{
			Name:   "same charge, later successful",
			Header: header,
			Body:   []byte(`{"event":"charge.completed","data":{"id":285959875,"tx_ref":"ref_1","status":"successful"}}`),
		},
	)
}
