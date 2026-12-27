// Copyright 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import (
	"errors"
	"fmt"
	"testing"
)

func TestAttestationError_Error(t *testing.T) {
	tests := []struct {
		name    string
		message string
		want    string
	}{
		{
			name:    "simple message",
			message: "bad attestation",
			want:    "failure to attest remote enclave: bad attestation",
		},
		{
			name:    "empty message",
			message: "",
			want:    "failure to attest remote enclave: ",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &AttestationError{Message: tt.message}
			if got := e.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEnclaveError_Error(t *testing.T) {
	tests := []struct {
		name string
		err  *EnclaveError
		want string
	}{
		{
			name: "with wrapped error",
			err: &EnclaveError{
				Kind:    ErrNoiseHandshake,
				Message: "handshake failed",
				Err:     fmt.Errorf("underlying"),
			},
			want: "handshake failed: underlying",
		},
		{
			name: "without wrapped error",
			err: &EnclaveError{
				Kind:    ErrAttestationData,
				Message: "data invalid",
			},
			want: "data invalid",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEnclaveError_Unwrap(t *testing.T) {
	inner := fmt.Errorf("inner error")
	e := &EnclaveError{Err: inner}
	if got := e.Unwrap(); got != inner {
		t.Errorf("Unwrap() = %v, want %v", got, inner)
	}

	eNoInner := &EnclaveError{}
	if got := eNoInner.Unwrap(); got != nil {
		t.Errorf("Unwrap() on nil Err = %v, want nil", got)
	}
}

func TestNewAttestationDataError(t *testing.T) {
	e := newAttestationDataError("bad data")
	if e.Kind != ErrAttestationData {
		t.Errorf("Kind = %d, want %d", e.Kind, ErrAttestationData)
	}
	if e.Err != nil {
		t.Errorf("Err should be nil")
	}
	if got := e.Error(); got != "attestation data invalid: bad data" {
		t.Errorf("Error() = %q", got)
	}
}

func TestNewNoiseHandshakeError(t *testing.T) {
	inner := fmt.Errorf("noise fail")
	e := newNoiseHandshakeError(inner)
	if e.Kind != ErrNoiseHandshake {
		t.Errorf("Kind = %d, want %d", e.Kind, ErrNoiseHandshake)
	}
	if !errors.Is(e, inner) {
		t.Error("should unwrap to inner error")
	}
}

func TestNewNoiseCommunicationError(t *testing.T) {
	inner := fmt.Errorf("comm fail")
	e := newNoiseCommunicationError(inner)
	if e.Kind != ErrNoiseCommunication {
		t.Errorf("Kind = %d, want %d", e.Kind, ErrNoiseCommunication)
	}
	if !errors.Is(e, inner) {
		t.Error("should unwrap to inner error")
	}
}

func TestNewAttestationError(t *testing.T) {
	inner := fmt.Errorf("attest fail")
	e := newAttestationError(inner)
	if e.Kind != ErrAttestationFailure {
		t.Errorf("Kind = %d, want %d", e.Kind, ErrAttestationFailure)
	}
	if !errors.Is(e, inner) {
		t.Error("should unwrap to inner error")
	}
}

func TestClientConnectionError_Error(t *testing.T) {
	tests := []struct {
		name string
		err  *ClientConnectionError
		want string
	}{
		{
			name: "with wrapped error",
			err:  &ClientConnectionError{Err: fmt.Errorf("decrypt failed")},
			want: "noise error: decrypt failed",
		},
		{
			name: "with message only",
			err:  &ClientConnectionError{Message: "bad state"},
			want: "noise error: bad state",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestClientConnectionError_Unwrap(t *testing.T) {
	inner := fmt.Errorf("inner")
	e := &ClientConnectionError{Err: inner}
	if got := e.Unwrap(); got != inner {
		t.Errorf("Unwrap() = %v, want %v", got, inner)
	}

	eNil := &ClientConnectionError{}
	if got := eNil.Unwrap(); got != nil {
		t.Errorf("Unwrap() on nil = %v, want nil", got)
	}
}

func TestHSMError_Error(t *testing.T) {
	tests := []struct {
		name string
		err  *HSMError
		want string
	}{
		{
			name: "communication error",
			err:  &HSMError{Kind: ErrHSMCommunication, Err: fmt.Errorf("timeout")},
			want: "error in communication to HSM (timeout)",
		},
		{
			name: "handshake error",
			err:  &HSMError{Kind: ErrHSMHandshake, Err: fmt.Errorf("bad key")},
			want: "error in handshake to HSM (bad key)",
		},
		{
			name: "trusted code error",
			err:  &HSMError{Kind: ErrTrustedCode},
			want: "trusted HSM process does not match trusted code hash",
		},
		{
			name: "invalid public key",
			err:  &HSMError{Kind: ErrInvalidPublicKey},
			want: fmt.Sprintf("invalid public key, must be %d bytes", PubKeySize),
		},
		{
			name: "invalid code hash",
			err:  &HSMError{Kind: ErrInvalidCodeHash},
			want: fmt.Sprintf("invalid code hashes, must be >0 hashes, each exactly %d bytes", CodeHashSize),
		},
		{
			name: "invalid bridge state",
			err:  &HSMError{Kind: ErrHSMInvalidBridgeState},
			want: "invalid bridge state",
		},
		{
			name: "default/unknown kind",
			err:  &HSMError{Kind: HSMErrorKind(99), Message: "custom msg"},
			want: "custom msg",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestHSMError_Unwrap(t *testing.T) {
	inner := fmt.Errorf("hsm inner")
	e := &HSMError{Err: inner}
	if got := e.Unwrap(); got != inner {
		t.Errorf("Unwrap() = %v, want %v", got, inner)
	}
}

func TestDcapError_Error(t *testing.T) {
	tests := []struct {
		name string
		err  *DcapError
		want string
	}{
		{
			name: "no context",
			err:  &DcapError{Message: "bad quote"},
			want: "bad quote",
		},
		{
			name: "single context",
			err:  &DcapError{Message: "bad quote", Context: []string{"verify"}},
			want: "(verify) bad quote",
		},
		{
			name: "multiple contexts reversed",
			err:  &DcapError{Message: "fail", Context: []string{"inner", "outer"}},
			want: "(outer -> inner) fail",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDcapError_withContext(t *testing.T) {
	e := newDcapError("msg")
	if len(e.Context) != 0 {
		t.Fatal("expected empty context")
	}
	e2 := e.withContext("ctx1")
	if e2 != e {
		t.Error("withContext should return the same pointer")
	}
	if len(e.Context) != 1 || e.Context[0] != "ctx1" {
		t.Errorf("Context = %v, want [ctx1]", e.Context)
	}
	_ = e.withContext("ctx2")
	if len(e.Context) != 2 {
		t.Errorf("Context should have 2 entries, got %d", len(e.Context))
	}
}

func TestIsDcapError(t *testing.T) {
	dcap := &DcapError{Message: "test"}
	if !IsDcapError(dcap) {
		t.Error("IsDcapError should return true for DcapError")
	}

	wrapped := fmt.Errorf("wrapped: %w", dcap)
	if !IsDcapError(wrapped) {
		t.Error("IsDcapError should return true for wrapped DcapError")
	}

	other := fmt.Errorf("not dcap")
	if IsDcapError(other) {
		t.Error("IsDcapError should return false for non-DcapError")
	}
}

func TestCRLVerificationError(t *testing.T) {
	e := &CRLVerificationError{SerialNumber: "123", Issuer: "Intel"}
	got := e.Error()
	if got != "certificate with serial 123 from issuer Intel is revoked" {
		t.Errorf("Error() = %q", got)
	}
}

func TestCRLSignatureError(t *testing.T) {
	e := &CRLSignatureError{Message: "bad sig"}
	got := e.Error()
	if got != "CRL signature verification failed: bad sig" {
		t.Errorf("Error() = %q", got)
	}
}

func TestEndorsementSignatureError(t *testing.T) {
	e := &EndorsementSignatureError{Field: "tcbInfo", Message: "invalid"}
	got := e.Error()
	if got != "endorsement signature verification failed for tcbInfo: invalid" {
		t.Errorf("Error() = %q", got)
	}
}

func TestQETCBStatusError(t *testing.T) {
	e := &QETCBStatusError{Status: "OutOfDate", ISVSVN: 3}
	got := e.Error()
	if got != `QE TCB status "OutOfDate" is not acceptable for isvsvn 3` {
		t.Errorf("Error() = %q", got)
	}
}

func TestEnclaveIdentityTypeError(t *testing.T) {
	e := &EnclaveIdentityTypeError{Expected: "QE", Actual: "TDX"}
	got := e.Error()
	if got != `enclave identity type mismatch: expected "QE", got "TDX"` {
		t.Errorf("Error() = %q", got)
	}
}

func TestEnclaveIdentityVersionError(t *testing.T) {
	e := &EnclaveIdentityVersionError{Expected: 2, Actual: 3}
	got := e.Error()
	if got != "unsupported enclave identity version: expected 2, got 3" {
		t.Errorf("Error() = %q", got)
	}
}

func TestTCBTypeError(t *testing.T) {
	e := &TCBTypeError{Expected: 0, Actual: 1}
	got := e.Error()
	if got != "unsupported tcbType: expected 0, got 1" {
		t.Errorf("Error() = %q", got)
	}
}

func TestTrailingDataError(t *testing.T) {
	e := &TrailingDataError{Expected: 100, Actual: 120}
	got := e.Error()
	if got != "trailing data after evidence: expected 100 bytes, got 120" {
		t.Errorf("Error() = %q", got)
	}
}

func TestQETCBLevelNotFoundError(t *testing.T) {
	e := &QETCBLevelNotFoundError{ISVSVN: 7}
	got := e.Error()
	if got != "no matching QE TCB level found for isvsvn 7" {
		t.Errorf("Error() = %q", got)
	}
}

// TestRaftConfigDecodeError covers Error() and Unwrap() on RaftConfigDecodeError.
func TestRaftConfigDecodeError(t *testing.T) {
	t.Run("with inner error", func(t *testing.T) {
		inner := errors.New("json decode: unexpected EOF")
		e := &RaftConfigDecodeError{Err: inner}
		msg := e.Error()
		if msg == "" {
			t.Fatal("Error() returned empty string")
		}
		if !errors.Is(e, inner) {
			t.Error("Unwrap should expose inner error via errors.Is")
		}
	})

	t.Run("nil inner error", func(t *testing.T) {
		e := &RaftConfigDecodeError{}
		msg := e.Error()
		if msg == "" {
			t.Fatal("Error() returned empty string for nil inner")
		}
		if e.Unwrap() != nil {
			t.Error("Unwrap() should return nil when Err is nil")
		}
	})
}

// ---------------------------------------------------------------------------
// Error types: Error() and Unwrap()
// ---------------------------------------------------------------------------

func TestUint16OverflowError(t *testing.T) {
	e := &Uint16OverflowError{Field: "isvsvn", Value: 70000}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	// Must mention the field name and value.
	if !contains(msg, "isvsvn") {
		t.Fatalf("Error() should mention field name, got: %s", msg)
	}
	if !contains(msg, "70000") {
		t.Fatalf("Error() should mention the value, got: %s", msg)
	}
}

func TestQEVendorIDMismatchError(t *testing.T) {
	var actual [16]byte
	actual[0] = 0xAB
	e := &QEVendorIDMismatchError{Actual: actual}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	if !contains(msg, "Intel") {
		t.Fatalf("Error() should mention Intel, got: %s", msg)
	}
}

func TestQEAttributesMismatchError(t *testing.T) {
	e := &QEAttributesMismatchError{Index: 3, Expected: 0x04, Actual: 0x08}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	if !contains(msg, "3") {
		t.Fatalf("Error() should mention index 3, got: %s", msg)
	}
}

func TestMRSignerMismatchError(t *testing.T) {
	var expected, actual [32]byte
	expected[0] = 0xAA
	actual[0] = 0xBB
	e := &MRSignerMismatchError{Expected: expected, Actual: actual}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	if !contains(msg, "mrsigner") {
		t.Fatalf("Error() should mention mrsigner, got: %s", msg)
	}
}

func TestISVProdIDMismatchError(t *testing.T) {
	e := &ISVProdIDMismatchError{Expected: 1, Actual: 2}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	if !contains(msg, "isvprodid") {
		t.Fatalf("Error() should mention isvprodid, got: %s", msg)
	}
}

func TestMiscselectMismatchError(t *testing.T) {
	e := &MiscselectMismatchError{Expected: 0x00000000, Actual: 0x00000001}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	if !contains(msg, "miscselect") {
		t.Fatalf("Error() should mention miscselect, got: %s", msg)
	}
}

func TestTCBStatusUnacceptableError(t *testing.T) {
	e := &TCBStatusUnacceptableError{Status: "Revoked"}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	if !contains(msg, "Revoked") {
		t.Fatalf("Error() should mention status Revoked, got: %s", msg)
	}
}

func TestEnclaveIdentityParseError_WithErr(t *testing.T) {
	inner := errors.New("json decode failure")
	e := &EnclaveIdentityParseError{Err: inner}
	msg := e.Error()
	if !contains(msg, "json decode failure") {
		t.Fatalf("Error() should contain inner error, got: %s", msg)
	}
	if e.Unwrap() != inner {
		t.Fatal("Unwrap() should return inner error")
	}
}

func TestEnclaveIdentityParseError_NoErr(t *testing.T) {
	e := &EnclaveIdentityParseError{}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string even without inner error")
	}
	if e.Unwrap() != nil {
		t.Fatal("Unwrap() should return nil when no inner error")
	}
}

func TestTCBLevelVersionInconsistencyError_V3(t *testing.T) {
	e := &TCBLevelVersionInconsistencyError{ExpectedV3: true}
	msg := e.Error()
	if !contains(msg, "v3") {
		t.Fatalf("Error() should mention v3, got: %s", msg)
	}
}

func TestTCBLevelVersionInconsistencyError_V2(t *testing.T) {
	e := &TCBLevelVersionInconsistencyError{ExpectedV3: false}
	msg := e.Error()
	if !contains(msg, "v2") {
		t.Fatalf("Error() should mention v2, got: %s", msg)
	}
}

func TestTCBUnsupportedError(t *testing.T) {
	e := &TCBUnsupportedError{}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	if !contains(msg, "unsupported") {
		t.Fatalf("Error() should mention unsupported, got: %s", msg)
	}
}

func TestDcapOperationError_WithErr(t *testing.T) {
	inner := errors.New("cert chain error")
	e := &DcapOperationError{Operation: "verify certs", Err: inner}
	msg := e.Error()
	if !contains(msg, "verify certs") {
		t.Fatalf("Error() should mention operation, got: %s", msg)
	}
	if !contains(msg, "cert chain error") {
		t.Fatalf("Error() should contain inner error, got: %s", msg)
	}
	if e.Unwrap() != inner {
		t.Fatal("Unwrap() should return inner error")
	}
}

func TestDcapOperationError_NoErr(t *testing.T) {
	e := &DcapOperationError{Operation: "parse endorsements"}
	msg := e.Error()
	if !contains(msg, "parse endorsements") {
		t.Fatalf("Error() should mention operation, got: %s", msg)
	}
	if e.Unwrap() != nil {
		t.Fatal("Unwrap() should return nil when no inner error")
	}
}

func TestDcapValidationError(t *testing.T) {
	e := &DcapValidationError{Detail: "MRENCLAVE mismatch"}
	msg := e.Error()
	if !contains(msg, "MRENCLAVE mismatch") {
		t.Fatalf("Error() should contain detail, got: %s", msg)
	}
}

func TestEvidenceParseError_WithErr(t *testing.T) {
	inner := errors.New("buffer too short")
	e := &EvidenceParseError{Detail: "quote body", Err: inner}
	msg := e.Error()
	if !contains(msg, "quote body") {
		t.Fatalf("Error() should mention detail, got: %s", msg)
	}
	if !contains(msg, "buffer too short") {
		t.Fatalf("Error() should contain inner error, got: %s", msg)
	}
	if e.Unwrap() != inner {
		t.Fatal("Unwrap() should return inner error")
	}
}

func TestEvidenceParseError_NoErr(t *testing.T) {
	e := &EvidenceParseError{Detail: "invalid quote version"}
	msg := e.Error()
	if !contains(msg, "invalid quote version") {
		t.Fatalf("Error() should contain detail, got: %s", msg)
	}
	if e.Unwrap() != nil {
		t.Fatal("Unwrap() should return nil when no inner error")
	}
}

func TestEndorsementParseError_WithErr(t *testing.T) {
	inner := errors.New("decode failure")
	e := &EndorsementParseError{Detail: "tcbInfo field", Err: inner}
	msg := e.Error()
	if !contains(msg, "tcbInfo field") {
		t.Fatalf("Error() should mention detail, got: %s", msg)
	}
	if e.Unwrap() != inner {
		t.Fatal("Unwrap() should return inner error")
	}
}

func TestEndorsementParseError_NoErr(t *testing.T) {
	e := &EndorsementParseError{Detail: "missing signature"}
	msg := e.Error()
	if !contains(msg, "missing signature") {
		t.Fatalf("Error() should contain detail, got: %s", msg)
	}
	if e.Unwrap() != nil {
		t.Fatal("Unwrap() should return nil when no inner error")
	}
}

func TestASN1ParseError_WithErr(t *testing.T) {
	inner := errors.New("unexpected tag")
	e := &ASN1ParseError{Detail: "SGX extension", Err: inner}
	msg := e.Error()
	if !contains(msg, "ASN.1") {
		t.Fatalf("Error() should mention ASN.1, got: %s", msg)
	}
	if !contains(msg, "SGX extension") {
		t.Fatalf("Error() should mention detail, got: %s", msg)
	}
	if e.Unwrap() != inner {
		t.Fatal("Unwrap() should return inner error")
	}
}

func TestASN1ParseError_NoErr(t *testing.T) {
	e := &ASN1ParseError{Detail: "empty sequence"}
	msg := e.Error()
	if !contains(msg, "empty sequence") {
		t.Fatalf("Error() should contain detail, got: %s", msg)
	}
	if e.Unwrap() != nil {
		t.Fatal("Unwrap() should return nil when no inner error")
	}
}

func TestCertChainError_WithErr(t *testing.T) {
	inner := errors.New("signature invalid")
	e := &CertChainError{Detail: "root cert verification", Err: inner}
	msg := e.Error()
	if !contains(msg, "root cert verification") {
		t.Fatalf("Error() should mention detail, got: %s", msg)
	}
	if e.Unwrap() != inner {
		t.Fatal("Unwrap() should return inner error")
	}
}

func TestCertChainError_NoErr(t *testing.T) {
	e := &CertChainError{Detail: "chain length exceeded"}
	msg := e.Error()
	if !contains(msg, "chain length exceeded") {
		t.Fatalf("Error() should contain detail, got: %s", msg)
	}
	if e.Unwrap() != nil {
		t.Fatal("Unwrap() should return nil when no inner error")
	}
}

func TestClaimsError(t *testing.T) {
	e := &ClaimsError{Detail: "claims hash mismatch"}
	msg := e.Error()
	if !contains(msg, "claims hash mismatch") {
		t.Fatalf("Error() should contain detail, got: %s", msg)
	}
}

func TestFMSPCMismatchError(t *testing.T) {
	e := &FMSPCMismatchError{
		PCKExtension: []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66},
		TCBInfo:      []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
	}
	msg := e.Error()
	if !contains(msg, "fmspc") {
		t.Fatalf("Error() should mention fmspc, got: %s", msg)
	}
}

func TestPCEIDMismatchError(t *testing.T) {
	e := &PCEIDMismatchError{
		PCKExtension: []byte{0x00, 0x00},
		TCBInfo:      []byte{0x01, 0x00},
	}
	msg := e.Error()
	if !contains(msg, "pceid") {
		t.Fatalf("Error() should mention pceid, got: %s", msg)
	}
}

func TestHexDecodeError(t *testing.T) {
	e := &HexDecodeError{Char: 'G'}
	msg := e.Error()
	if !contains(msg, "G") {
		t.Fatalf("Error() should mention the invalid character, got: %s", msg)
	}
}

func TestJSONFieldError(t *testing.T) {
	e := &JSONFieldError{Field: "tcbStatus", Detail: "field missing"}
	msg := e.Error()
	if !contains(msg, "tcbStatus") {
		t.Fatalf("Error() should mention field name, got: %s", msg)
	}
	if !contains(msg, "field missing") {
		t.Fatalf("Error() should mention detail, got: %s", msg)
	}
}

func TestAttestKeyError(t *testing.T) {
	e := &AttestKeyError{Detail: "not a P-256 key"}
	msg := e.Error()
	if !contains(msg, "not a P-256 key") {
		t.Fatalf("Error() should contain detail, got: %s", msg)
	}
}

func TestSignatureFormatError(t *testing.T) {
	e := &SignatureFormatError{Expected: 64, Actual: 32}
	msg := e.Error()
	if !contains(msg, "64") {
		t.Fatalf("Error() should mention expected size, got: %s", msg)
	}
	if !contains(msg, "32") {
		t.Fatalf("Error() should mention actual size, got: %s", msg)
	}
}

func TestPEMParseError_WithErr(t *testing.T) {
	inner := errors.New("no PEM block")
	e := &PEMParseError{Detail: "PCK cert chain", Err: inner}
	msg := e.Error()
	if !contains(msg, "PCK cert chain") {
		t.Fatalf("Error() should mention detail, got: %s", msg)
	}
	if e.Unwrap() != inner {
		t.Fatal("Unwrap() should return inner error")
	}
}

func TestPEMParseError_NoErr(t *testing.T) {
	e := &PEMParseError{Detail: "empty PEM data"}
	msg := e.Error()
	if !contains(msg, "empty PEM data") {
		t.Fatalf("Error() should contain detail, got: %s", msg)
	}
	if e.Unwrap() != nil {
		t.Fatal("Unwrap() should return nil when no inner error")
	}
}

func TestCRLParseError_WithErr(t *testing.T) {
	inner := errors.New("DER decode failure")
	e := &CRLParseError{Err: inner}
	msg := e.Error()
	if !contains(msg, "DER decode failure") {
		t.Fatalf("Error() should contain inner error, got: %s", msg)
	}
	if e.Unwrap() != inner {
		t.Fatal("Unwrap() should return inner error")
	}
}

func TestCRLParseError_NoErr(t *testing.T) {
	e := &CRLParseError{}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	if e.Unwrap() != nil {
		t.Fatal("Unwrap() should return nil when no inner error")
	}
}

func TestHandshakeIncompleteError(t *testing.T) {
	e := &HandshakeIncompleteError{}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	if !contains(msg, "handshake") {
		t.Fatalf("Error() should mention handshake, got: %s", msg)
	}
}

func TestProtobufWireTypeError(t *testing.T) {
	e := &ProtobufWireTypeError{WireType: 5, FieldNumber: 3}
	msg := e.Error()
	if !contains(msg, "5") {
		t.Fatalf("Error() should mention wire type 5, got: %s", msg)
	}
	if !contains(msg, "3") {
		t.Fatalf("Error() should mention field 3, got: %s", msg)
	}
}

func TestClaimsParseError(t *testing.T) {
	e := &ClaimsParseError{Detail: "unexpected claims format"}
	msg := e.Error()
	if !contains(msg, "unexpected claims format") {
		t.Fatalf("Error() should contain detail, got: %s", msg)
	}
}

func TestEndorsementValidationError(t *testing.T) {
	e := &EndorsementValidationError{Detail: "expired endorsement"}
	msg := e.Error()
	if !contains(msg, "expired endorsement") {
		t.Fatalf("Error() should contain detail, got: %s", msg)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		indexString(s, substr) >= 0)
}

func indexString(s, substr string) int {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}

// --- Error types ---

func TestEnclaveError_UnwrapNil(t *testing.T) {
	e := &EnclaveError{Kind: ErrAttestationData, Message: "test"}
	if e.Unwrap() != nil {
		t.Error("expected nil Unwrap for error without Err")
	}
}

func TestClientConnectionError_MessageOnly(t *testing.T) {
	e := &ClientConnectionError{Message: "custom message"}
	want := "noise error: custom message"
	if e.Error() != want {
		t.Errorf("Error() = %q, want %q", e.Error(), want)
	}
	if e.Unwrap() != nil {
		t.Error("expected nil Unwrap")
	}
}

func TestHSMError_AllKinds(t *testing.T) {
	tests := []struct {
		kind HSMErrorKind
		want string
	}{
		{ErrHSMCommunication, "error in communication"},
		{ErrHSMHandshake, "error in handshake"},
		{ErrTrustedCode, "trusted HSM process"},
		{ErrInvalidPublicKey, "invalid public key"},
		{ErrInvalidCodeHash, "invalid code hashes"},
		{ErrHSMInvalidBridgeState, "invalid bridge state"},
	}
	for _, tt := range tests {
		e := &HSMError{Kind: tt.kind}
		msg := e.Error()
		if len(msg) == 0 {
			t.Errorf("empty error message for kind %d", tt.kind)
		}
	}
}

func TestHSMError_DefaultKind(t *testing.T) {
	e := &HSMError{Kind: HSMErrorKind(99), Message: "custom"}
	if e.Error() != "custom" {
		t.Errorf("Error() = %q, want %q", e.Error(), "custom")
	}
}

func TestDcapError_WithContext(t *testing.T) {
	e := newDcapError("test error")
	_ = e.withContext("ctx1").withContext("ctx2")
	msg := e.Error()
	if len(msg) == 0 {
		t.Error("expected non-empty error message")
	}
}

func TestDcapError_NoContext(t *testing.T) {
	e := newDcapError("plain error")
	if e.Error() != "plain error" {
		t.Errorf("Error() = %q, want %q", e.Error(), "plain error")
	}
}

// ---------------------------------------------------------------------------
// RootCRLVerificationError error type
// ---------------------------------------------------------------------------

func TestRootCRLVerificationError_WithErr(t *testing.T) {
	inner := errors.New("invalid signature")
	e := &RootCRLVerificationError{Err: inner}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	if e.Unwrap() != inner {
		t.Fatal("Unwrap() should return inner error")
	}
}

func TestRootCRLVerificationError_NoErr(t *testing.T) {
	e := &RootCRLVerificationError{}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	if e.Unwrap() != nil {
		t.Fatal("Unwrap() should return nil when no inner error")
	}
}

// ---------------------------------------------------------------------------
// PostQuantumUnsupportedError
// ---------------------------------------------------------------------------

func TestPostQuantumUnsupportedError(t *testing.T) {
	e := &PostQuantumUnsupportedError{}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() should return non-empty string")
	}
	if !containsStr(msg, "PostQuantum") {
		t.Fatalf("Error() should mention PostQuantum, got: %s", msg)
	}
}

func containsStr(s, substr string) bool {
	if len(s) < len(substr) {
		return false
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
