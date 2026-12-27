package net

import (
	"errors"
	"strings"
	"testing"
)

func TestErrCdsiNoTokenInResponseType_Error(t *testing.T) {
	e := &ErrCdsiNoTokenInResponseType{}
	msg := e.Error()
	if msg != "cdsi: no token in response" {
		t.Errorf("Error() = %q, want %q", msg, "cdsi: no token in response")
	}
	// Verify it satisfies the error interface.
	var target *ErrCdsiNoTokenInResponseType
	if !errors.As(e, &target) {
		t.Fatal("errors.As must find *ErrCdsiNoTokenInResponseType in itself")
	}
}

func TestErrChatDisconnectedType_Error(t *testing.T) {
	e := &ErrChatDisconnectedType{}
	msg := e.Error()
	if msg != "chat: connection is disconnected" {
		t.Errorf("Error() = %q, want %q", msg, "chat: connection is disconnected")
	}
	var target *ErrChatDisconnectedType
	if !errors.As(e, &target) {
		t.Fatal("errors.As must find *ErrChatDisconnectedType in itself")
	}
}

func TestErrMissingRaftConfig_Error(t *testing.T) {
	e := &ErrMissingRaftConfig{}
	msg := e.Error()
	if msg != "net: raft config must be present for SGX enclave" {
		t.Errorf("Error() = %q, want %q", msg, "net: raft config must be present for SGX enclave")
	}
	var target *ErrMissingRaftConfig
	if !errors.As(e, &target) {
		t.Fatal("errors.As must find *ErrMissingRaftConfig in itself")
	}
}

func TestErrRequestConnectionMismatch_Error(t *testing.T) {
	e := &ErrRequestConnectionMismatch{Requests: 3, Connections: 2}
	msg := e.Error()
	if !strings.Contains(msg, "3") || !strings.Contains(msg, "2") {
		t.Errorf("Error() = %q must contain request/connection counts", msg)
	}

	// Zero values produce a valid message.
	e2 := &ErrRequestConnectionMismatch{}
	if e2.Error() == "" {
		t.Fatal("Error() must not be empty for zero-value struct")
	}
}

func TestErrNoServerResponse_Error(t *testing.T) {
	e := &ErrNoServerResponse{ServerIndex: 5}
	msg := e.Error()
	if !strings.Contains(msg, "5") {
		t.Errorf("Error() = %q must contain server index", msg)
	}

	// Index 0 also produces a valid message.
	e2 := &ErrNoServerResponse{ServerIndex: 0}
	if e2.Error() == "" {
		t.Fatal("Error() must not be empty for server index 0")
	}
}

// TestErrMissingRaftConfig_ReturnedBySvrSgxHandshaker verifies the typed error is
// actually returned when RaftConfig is nil (already tested in enclave_test.go but
// we verify the Error() string here).

func TestErrMissingRaftConfig_FromHandshaker(t *testing.T) {
	h := &SvrSgxHandshaker{}
	params := &EndpointParams{
		MrEnclave:  MrEnclave{Value: []byte{0x01}, Kind: EnclaveKindSvrSgx},
		RaftConfig: nil,
	}
	_, err := h.NewHandshake(params, nil)
	if err == nil {
		t.Fatal("expected error for nil RaftConfig")
	}
	var e *ErrMissingRaftConfig
	if !errors.As(err, &e) {
		t.Fatalf("expected *ErrMissingRaftConfig, got %T: %v", err, err)
	}
	// Exercises the Error() method via the error message.
	if e.Error() == "" {
		t.Fatal("ErrMissingRaftConfig.Error() must not be empty")
	}
}
