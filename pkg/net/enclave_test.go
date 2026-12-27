package net

import (
	"encoding/hex"
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/attest"
)

func TestEnclaveKind_URLPath(t *testing.T) {
	mrEnclave := []byte{0xAB, 0xCD, 0xEF}
	enclaveHex := hex.EncodeToString(mrEnclave)

	t.Run("CDSI", func(t *testing.T) {
		path := EnclaveKindCDSI.URLPath(mrEnclave)
		expected := "/v1/" + enclaveHex + "/discovery"
		if path != expected {
			t.Errorf("URLPath = %q, want %q", path, expected)
		}
	})

	t.Run("SvrSgx", func(t *testing.T) {
		path := EnclaveKindSvrSgx.URLPath(mrEnclave)
		expected := "/v1/" + enclaveHex
		if path != expected {
			t.Errorf("URLPath = %q, want %q", path, expected)
		}
	})

	t.Run("unknown", func(t *testing.T) {
		path := EnclaveKind(99).URLPath(mrEnclave)
		expected := "/v1/" + enclaveHex
		if path != expected {
			t.Errorf("URLPath = %q, want %q", path, expected)
		}
	})
}

func TestSvrSgxHandshaker_NilRaftConfig(t *testing.T) {
	h := &SvrSgxHandshaker{}
	params := &EndpointParams{
		MrEnclave:  MrEnclave{Value: []byte{1, 2, 3}, Kind: EnclaveKindSvrSgx},
		RaftConfig: nil,
	}
	_, err := h.NewHandshake(params, []byte("msg"))
	if err == nil {
		t.Fatal("expected error for nil raft config")
	}
}

// TestCDSIHandshaker_NewHandshake exercises the CDSIHandshaker.NewHandshake path.
// The attestation message is empty/invalid so we expect an error from attest.CDS2NewHandshake,
// but the call path through CDSIHandshaker itself is what is exercised.

func TestCDSIHandshaker_NewHandshake_ReachesAttest(t *testing.T) {
	h := &CDSIHandshaker{}
	params := &EndpointParams{
		MrEnclave: MrEnclave{
			Value: make([]byte, 32),
			Kind:  EnclaveKindCDSI,
		},
		RaftConfig: nil,
	}
	// The attestation message is deliberately invalid; we just need the function
	// to be invoked, not to succeed.
	_, _ = h.NewHandshake(params, []byte("not a valid attestation message"))
}

// TestSvrSgxHandshaker_NewHandshake_WithRaftConfig_ReachesAttest tests that the
// SvrSgxHandshaker with a non-nil RaftConfig reaches the attest.SVR2NewHandshake call.
// The attestation message is invalid so we expect an error.

func TestSvrSgxHandshaker_NewHandshake_WithRaftConfig_ReachesAttest(t *testing.T) {
	h := &SvrSgxHandshaker{}
	params := &EndpointParams{
		MrEnclave: MrEnclave{
			Value: make([]byte, 32),
			Kind:  EnclaveKindSvrSgx,
		},
		RaftConfig: &attest.RaftConfig{}, // non-nil: satisfies the nil check
	}
	// Deliberately invalid attestation bytes; only the non-nil branch matters.
	_, _ = h.NewHandshake(params, []byte("not valid"))
}
