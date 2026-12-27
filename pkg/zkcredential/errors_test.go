package zkcredential

import (
	"errors"
	"strings"
	"testing"
)

func TestErrDerivingScalar_Methods(t *testing.T) {
	inner := errors.New("inner error")
	e := &ErrDerivingScalar{Label: "scalar_t", Err: inner}
	msg := e.Error()
	if !strings.Contains(msg, "scalar_t") {
		t.Errorf("Error() = %q, want 'scalar_t'", msg)
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

func TestErrDerivingPoint_Methods(t *testing.T) {
	inner := errors.New("point fail")
	e := &ErrDerivingPoint{Label: "point_U", Err: inner}
	msg := e.Error()
	if !strings.Contains(msg, "point_U") {
		t.Errorf("Error() = %q, want 'point_U'", msg)
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

func TestErrTooManyAttributes_Error(t *testing.T) {
	e := &ErrTooManyAttributes{Max: 7}
	msg := e.Error()
	if !strings.Contains(msg, "7") {
		t.Errorf("Error() = %q, want '7'", msg)
	}
}

func TestErrMissingInverseDomain_Error(t *testing.T) {
	e := &ErrMissingInverseDomain{}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if !strings.Contains(msg, "inverse") {
		t.Errorf("Error() = %q, want 'inverse'", msg)
	}
}

func TestErrCiphertextSize_Error(t *testing.T) {
	e := &ErrCiphertextSize{Got: 32}
	msg := e.Error()
	if !strings.Contains(msg, "32") {
		t.Errorf("Error() = %q, want '32'", msg)
	}
}

func TestErrInvalidEncoding_Methods(t *testing.T) {
	inner := errors.New("bad bytes")
	e := &ErrInvalidEncoding{Field: "point", Err: inner}
	msg := e.Error()
	if !strings.Contains(msg, "point") {
		t.Errorf("Error() = %q, want 'point'", msg)
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

func TestErrCredentialSize_Error(t *testing.T) {
	e := &ErrCredentialSize{Got: 48}
	msg := e.Error()
	if !strings.Contains(msg, "48") {
		t.Errorf("Error() = %q, want '48'", msg)
	}
}

func TestErrProofCreation_Methods(t *testing.T) {
	inner := errors.New("proof fail")
	e := &ErrProofCreation{ProofType: "issuance", Err: inner}
	msg := e.Error()
	if !strings.Contains(msg, "issuance") {
		t.Errorf("Error() = %q, want 'issuance'", msg)
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

func TestErrComputingCredential_Methods(t *testing.T) {
	inner := errors.New("compute fail")
	e := &ErrComputingCredential{Err: inner}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

func TestErrMissingHiddenAttributes_Error(t *testing.T) {
	e := &ErrMissingHiddenAttributes{}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
}

func TestErrTooManyHiddenAttributes_Error(t *testing.T) {
	e := &ErrTooManyHiddenAttributes{Max: 3}
	msg := e.Error()
	if !strings.Contains(msg, "3") {
		t.Errorf("Error() = %q, want '3'", msg)
	}
}

func TestErrGeneratingBlindingKey_Methods(t *testing.T) {
	inner := errors.New("keygen fail")
	e := &ErrGeneratingBlindingKey{Err: inner}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

func TestErrGeneratingBlindingNonce_Methods(t *testing.T) {
	inner := errors.New("nonce fail")
	e := &ErrGeneratingBlindingNonce{Err: inner}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

func TestErrComputingBaseCredential_Methods(t *testing.T) {
	inner := errors.New("base cred fail")
	e := &ErrComputingBaseCredential{Err: inner}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

func TestErrGeneratingRootKey_Methods(t *testing.T) {
	inner := errors.New("root key fail")
	e := &ErrGeneratingRootKey{Err: inner}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

func TestErrDerivingTagScalar_Methods(t *testing.T) {
	inner := errors.New("tag fail")
	e := &ErrDerivingTagScalar{Err: inner}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

func TestErrMissingHiddenPoints_Error(t *testing.T) {
	e := &ErrMissingHiddenPoints{}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
}

func TestErrSHODerivePoint_Methods(t *testing.T) {
	inner := errors.New("sho point fail")
	e := &ErrSHODerivePoint{Err: inner}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

func TestErrSingleElligatorInputSize_Error(t *testing.T) {
	e := &ErrSingleElligatorInputSize{Got: 16}
	msg := e.Error()
	if !strings.Contains(msg, "16") {
		t.Errorf("Error() = %q, want '16'", msg)
	}
}

func TestErrSingleElligatorMap_Methods(t *testing.T) {
	inner := errors.New("map fail")
	e := &ErrSingleElligatorMap{Err: inner}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

func TestErrSHODeriveScalar_Methods(t *testing.T) {
	inner := errors.New("scalar fail")
	e := &ErrSHODeriveScalar{Err: inner}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return inner error")
	}
}

// TestErrKeyPairTypeAssertion_Error verifies the error message format.
func TestErrKeyPairTypeAssertion_Error(t *testing.T) {
	err := &ErrKeyPairTypeAssertion{Got: "unexpected"}
	msg := err.Error()
	if !strings.Contains(msg, "anyKeyPair") {
		t.Fatalf("error message %q does not mention anyKeyPair", msg)
	}
}
