package kem

import (
	"errors"
	"strings"
	"testing"
)

// TestTypedErrorsMatchSentinels checks that the typed errors the package
// returns match the sentinels its documentation names.
func TestTypedErrorsMatchSentinels(t *testing.T) {
	_, _, err := NewGuardedKyber1024().Encapsulate(&PublicKey{keyType: KeyTypeMLKEM768})
	if !errors.Is(err, ErrKeyTypeMismatch) {
		t.Errorf("Encapsulate with the wrong key type: %v does not match ErrKeyTypeMismatch", err)
	}
	if !errors.Is(&GuardedKeyDestroyedError{}, ErrGuardedKeyDestroyed) {
		t.Error("GuardedKeyDestroyedError does not match ErrGuardedKeyDestroyed")
	}
}

// --- Error type tests: Error() with and without wrapped error ---

func TestKeyGenError_WithErr(t *testing.T) {
	inner := errors.New("underlying failure")
	e := &KeyGenError{Algorithm: "kyber1024", Err: inner}
	msg := e.Error()
	if !strings.Contains(msg, "kyber1024") {
		t.Errorf("Error() = %q, want 'kyber1024'", msg)
	}
	if !strings.Contains(msg, "underlying failure") {
		t.Errorf("Error() = %q, want 'underlying failure'", msg)
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return the wrapped error")
	}
}

func TestKeyGenError_NilErr(t *testing.T) {
	e := &KeyGenError{Algorithm: "kyber768"}
	msg := e.Error()
	if !strings.Contains(msg, "kyber768") {
		t.Errorf("Error() = %q, want 'kyber768'", msg)
	}
	if e.Unwrap() != nil {
		t.Error("Unwrap() should return nil when no inner error")
	}
}

func TestMarshalError_WithErr(t *testing.T) {
	inner := errors.New("marshal fail")
	e := &MarshalError{Algorithm: "kyber1024", KeyKind: "public", Err: inner}
	msg := e.Error()
	if !strings.Contains(msg, "marshal") {
		t.Errorf("Error() = %q, want 'marshal'", msg)
	}
	if !strings.Contains(msg, "marshal fail") {
		t.Errorf("Error() = %q, want 'marshal fail'", msg)
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return the wrapped error")
	}
}

func TestMarshalError_NilErr(t *testing.T) {
	e := &MarshalError{Algorithm: "kyber768", KeyKind: "secret"}
	msg := e.Error()
	if !strings.Contains(msg, "kyber768") {
		t.Errorf("Error() = %q, want 'kyber768'", msg)
	}
	if e.Unwrap() != nil {
		t.Error("Unwrap() should return nil when no inner error")
	}
}

func TestUnmarshalError_WithErr(t *testing.T) {
	inner := errors.New("bad bytes")
	e := &UnmarshalError{Algorithm: "kyber768", KeyKind: "secret", Err: inner}
	msg := e.Error()
	if !strings.Contains(msg, "unmarshal") {
		t.Errorf("Error() = %q, want 'unmarshal'", msg)
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return the wrapped error")
	}
}

func TestUnmarshalError_NilErr(t *testing.T) {
	e := &UnmarshalError{Algorithm: "kyber1024", KeyKind: "public"}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if e.Unwrap() != nil {
		t.Error("Unwrap() should return nil")
	}
}

func TestEncapsulationError_WithErr(t *testing.T) {
	inner := errors.New("encap fail")
	e := &EncapsulationError{Algorithm: "kyber768", Err: inner}
	msg := e.Error()
	if !strings.Contains(msg, "encapsulation") {
		t.Errorf("Error() = %q, want 'encapsulation'", msg)
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return the wrapped error")
	}
}

func TestEncapsulationError_NilErr(t *testing.T) {
	e := &EncapsulationError{Algorithm: "kyber1024"}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if e.Unwrap() != nil {
		t.Error("Unwrap() should return nil")
	}
}

func TestDecapsulationError_WithErr(t *testing.T) {
	inner := errors.New("decap fail")
	e := &DecapsulationError{Algorithm: "kyber768", Err: inner}
	msg := e.Error()
	if !strings.Contains(msg, "decapsulation") {
		t.Errorf("Error() = %q, want 'decapsulation'", msg)
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return the wrapped error")
	}
}

func TestDecapsulationError_NilErr(t *testing.T) {
	e := &DecapsulationError{Algorithm: "kyber1024"}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if e.Unwrap() != nil {
		t.Error("Unwrap() should return nil")
	}
}

func TestKeyTypeMismatchError_WithKeyKind(t *testing.T) {
	e := &KeyTypeMismatchError{Expected: KeyTypeKyber1024, Actual: KeyTypeKyber768, KeyKind: "secret key"}
	msg := e.Error()
	if !strings.Contains(msg, "secret key") {
		t.Errorf("Error() = %q, want 'secret key'", msg)
	}
	// Expected and Actual are both rendered as hex bytes.
	if !strings.Contains(msg, "0x08") {
		t.Errorf("Error() = %q, want expected type '0x08'", msg)
	}
	if !strings.Contains(msg, "0x07") {
		t.Errorf("Error() = %q, want actual type '0x07'", msg)
	}
}

func TestKeyTypeMismatchError_NoKeyKind(t *testing.T) {
	e := &KeyTypeMismatchError{Expected: KeyTypeMLKEM768, Actual: KeyTypeKyber1024}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	// Expected 0x09, actual 0x08.
	if !strings.Contains(msg, "0x09") {
		t.Errorf("Error() = %q, want expected type '0x09'", msg)
	}
}

func TestGuardedKeyAllocationError_WithErr(t *testing.T) {
	inner := errors.New("alloc failed")
	e := &GuardedKeyAllocationError{Operation: "test alloc", Err: inner}
	msg := e.Error()
	if !strings.Contains(msg, "test alloc") {
		t.Errorf("Error() = %q, want 'test alloc'", msg)
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return the wrapped error")
	}
}

func TestGuardedKeyAllocationError_NilErr(t *testing.T) {
	e := &GuardedKeyAllocationError{Operation: "alloc op"}
	msg := e.Error()
	if !strings.Contains(msg, "alloc op") {
		t.Errorf("Error() = %q, want 'alloc op'", msg)
	}
	if e.Unwrap() != nil {
		t.Error("Unwrap() should return nil")
	}
}

func TestGuardedKeyDestroyedError(t *testing.T) {
	e := &GuardedKeyDestroyedError{}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if !strings.Contains(msg, "destroyed") {
		t.Errorf("Error() = %q, want 'destroyed'", msg)
	}
}

func TestDeserializeError_WithErr(t *testing.T) {
	inner := errors.New("bad data")
	e := &DeserializeError{Err: inner}
	msg := e.Error()
	if !strings.Contains(msg, "deserialize") {
		t.Errorf("Error() = %q, want 'deserialize'", msg)
	}
	if !errors.Is(e, inner) {
		t.Error("Unwrap() should return the wrapped error")
	}
}

func TestDeserializeError_NilErr(t *testing.T) {
	e := &DeserializeError{}
	msg := e.Error()
	if msg == "" {
		t.Error("Error() returned empty string")
	}
	if e.Unwrap() != nil {
		t.Error("Unwrap() should return nil")
	}
}
