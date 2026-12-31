package hookeeptest

import (
	"context"
	"strings"
	"testing"

	"github.com/muhadev/hookeep"
)

func TestNewRequestErrors(t *testing.T) {
	custom := hookeep.VerifierFunc(func(context.Context, hookeep.Request) error { return nil })
	for name, tt := range map[string]struct {
		verifier hookeep.Verifier
		want     string
	}{
		"custom":       {custom, "sign the request yourself"},
		"missing":      {nil, "missing"},
		"empty secret": {hookeep.SharedSecret{Header: "X"}, "no secrets"},
		"unknown key":  {hookeep.Ed25519{Header: "X", PublicKeys: []string{strings.Repeat("ab", 32)}}, "hookeeptest.Ed25519Key"},
	} {
		_, err := newRequest(hookeep.SourceConfig{Verifier: tt.verifier}, "/", "{}")
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tt.want)
		}
	}
}

func TestEd25519KeyIsForgotten(t *testing.T) {
	var key string
	t.Run("inner", func(t *testing.T) { key = Ed25519Key(t) })
	if privateKey(key) != nil {
		t.Error("the private key outlived its test")
	}
}
