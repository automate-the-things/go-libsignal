package kdf

import (
	"errors"
	"testing"
)

// TestErrAllZeroSharedSecret_Error verifies the error message for the all-zero
// shared secret sentinel. This is a defence-in-depth guard against low-order keys.
func TestErrAllZeroSharedSecret_Error(t *testing.T) {
	err := &ErrAllZeroSharedSecret{}
	msg := err.Error()
	if msg == "" {
		t.Fatal("Error() should return a non-empty string")
	}
	if !containsString(msg, "zero") && !containsString(msg, "invalid") {
		t.Errorf("error message should describe the problem, got: %s", msg)
	}
}

// TestErrAllZeroSharedSecret_ErrorsIs verifies errors.As finds the type correctly.
func TestErrAllZeroSharedSecret_ErrorsAs(t *testing.T) {
	// The all-zero check is done inside validateAndCopySharedSecret.
	// We cannot trigger it via CalculateSharedSecret since curve25519.X25519
	// already rejects low-order keys. Test the error type directly instead.
	err := &ErrAllZeroSharedSecret{}
	var target *ErrAllZeroSharedSecret
	if !errors.As(err, &target) {
		t.Fatal("errors.As should match ErrAllZeroSharedSecret")
	}
}

// TestErrHKDFReadFull_Error verifies the error message for HKDF read failure.
func TestErrHKDFReadFull_Error(t *testing.T) {
	inner := errors.New("unexpected EOF")
	err := &ErrHKDFReadFull{Err: inner}
	msg := err.Error()
	if msg == "" {
		t.Fatal("Error() should return a non-empty string")
	}
	if !containsString(msg, "HKDF") {
		t.Errorf("error message should mention HKDF, got: %s", msg)
	}
	if !containsString(msg, inner.Error()) {
		t.Errorf("error message should include inner error, got: %s", msg)
	}
}

// TestErrHKDFReadFull_Unwrap verifies that Unwrap returns the inner error.
func TestErrHKDFReadFull_Unwrap(t *testing.T) {
	inner := errors.New("inner EOF")
	err := &ErrHKDFReadFull{Err: inner}
	if !errors.Is(err, inner) {
		t.Fatal("errors.Is should find inner error through Unwrap on ErrHKDFReadFull")
	}
}

// TestErrShortRead_Error verifies the error message for short reads from HKDF.
func TestErrShortRead_Error(t *testing.T) {
	err := &ErrShortRead{Expected: 96, Got: 64}
	msg := err.Error()
	if msg == "" {
		t.Fatal("Error() should return a non-empty string")
	}
	if !containsString(msg, "96") || !containsString(msg, "64") {
		t.Errorf("error message should contain expected and got values, got: %s", msg)
	}
}

// TestErrShortRead_ErrorsAs verifies that errors.As can extract ErrShortRead.
func TestErrShortRead_ErrorsAs(t *testing.T) {
	err := &ErrShortRead{Expected: 32, Got: 16}
	var target *ErrShortRead
	if !errors.As(err, &target) {
		t.Fatal("errors.As should match ErrShortRead")
	}
	if target.Expected != 32 || target.Got != 16 {
		t.Errorf("fields: Expected=%d Got=%d, want Expected=32 Got=16", target.Expected, target.Got)
	}
}

// containsString is a test helper to check for substring presence.
func containsString(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		func() bool {
			for i := 0; i <= len(s)-len(substr); i++ {
				if s[i:i+len(substr)] == substr {
					return true
				}
			}
			return false
		}())
}

func TestErrHKDFExpand_Error(t *testing.T) {
	inner := errors.New("io.ReadFull failed")
	err := &ErrHKDFExpand{Err: inner}
	msg := err.Error()
	if !containsString(msg, "expand") {
		t.Errorf("ErrHKDFExpand.Error() = %q, want 'expand'", msg)
	}
	if !errors.Is(err, inner) {
		t.Error("ErrHKDFExpand.Unwrap() should expose inner via errors.Is")
	}
}

func TestErrHKDFInvalidPRK_Error(t *testing.T) {
	err := &ErrHKDFInvalidPRK{Got: 16}
	msg := err.Error()
	if !containsString(msg, "16") {
		t.Errorf("ErrHKDFInvalidPRK.Error() = %q, want '16'", msg)
	}
	if !containsString(msg, "32") {
		t.Errorf("ErrHKDFInvalidPRK.Error() = %q, want '32'", msg)
	}
}
