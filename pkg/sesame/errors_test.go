package sesame

import (
	"errors"
	"testing"
)

// TestRestoreError_MatchesSentinel checks that the error of a failed rollback
// matches both ErrRestoreFailed and the error that caused the rollback.
func TestRestoreError_MatchesSentinel(t *testing.T) {
	original, restore := errors.New("original"), errors.New("restore")
	err := NewRestoreFailedError(original, restore)
	if !errors.Is(err, ErrRestoreFailed) {
		t.Error("RestoreError does not match ErrRestoreFailed")
	}
	if !errors.Is(err, original) {
		t.Error("RestoreError does not match its original error")
	}
	if errors.Is(err, ErrSendExpired) {
		t.Error("RestoreError matches an unrelated sentinel")
	}
}

func TestSelfDeviceError(t *testing.T) {
	err := NewSelfDeviceError("alice", 1)
	if !errors.Is(err, ErrSelfDevice) {
		t.Error("expected ErrSelfDevice")
	}
	if err.Error() == "" {
		t.Error("expected non-empty error message")
	}
}

func TestSelfDeviceError_Kind(t *testing.T) {
	err := NewSelfDeviceError("alice", 1)
	if err.Kind != ErrorKindSelfDevice {
		t.Errorf("expected ErrorKindSelfDevice, got %d", err.Kind)
	}
}

func TestSesameError_Is_NonSesameError(t *testing.T) {
	err := NewNoActiveSessionError("alice", 1)
	stdErr := errors.New("standard error")

	if errors.Is(err, stdErr) {
		t.Error("SesameError should not match a non-SesameError")
	}
}

func TestSesameError_Is_DifferentKind(t *testing.T) {
	err := NewNoActiveSessionError("alice", 1)
	if errors.Is(err, ErrDecryptionFailed) {
		t.Error("NoActiveSession error should not match DecryptionFailed")
	}
}

// TestRestoreError_ErrorAndUnwrapAndIs checks RestoreError.Error(), Unwrap(), Is().
func TestRestoreError_ErrorAndUnwrapAndIs(t *testing.T) {
	origErr := errors.New("original failure")
	restoreErr := errors.New("restore failure")

	re := NewRestoreFailedError(origErr, restoreErr)
	if re == nil {
		t.Fatal("NewRestoreFailedError returned nil")
	}

	msg := re.Error()
	if msg == "" {
		t.Fatal("Error() returned empty string")
	}
	if !strHas(msg, "original failure") {
		t.Errorf("Error() = %q, expected 'original failure'", msg)
	}
	if !strHas(msg, "restore failure") {
		t.Errorf("Error() = %q, expected 'restore failure'", msg)
	}

	// Unwrap returns the original error.
	if re.Unwrap() != origErr {
		t.Error("Unwrap() should return the original error")
	}

	// Is matches RestoreError by type.
	if !errors.Is(re, &RestoreError{}) {
		t.Error("errors.Is should match RestoreError")
	}

	// Is does not match SesameError.
	if errors.Is(re, ErrNoActiveSession) {
		t.Error("RestoreError should not match ErrNoActiveSession")
	}
}

// TestNewSendExpiredError checks the NewSendExpiredError constructor.
func TestNewSendExpiredError(t *testing.T) {
	err := NewSendExpiredError("alice", 1)
	if err == nil {
		t.Fatal("NewSendExpiredError returned nil")
	}

	msg := err.Error()
	if !strHas(msg, "alice") {
		t.Errorf("Error() = %q, expected 'alice'", msg)
	}
	if !strHas(msg, "MAXSEND") {
		t.Errorf("Error() = %q, expected 'MAXSEND'", msg)
	}

	if !errors.Is(err, ErrSendExpired) {
		t.Error("NewSendExpiredError should match ErrSendExpired sentinel")
	}
}

// TestSesameError_Error_WithCause verifies SesameError.Error() includes the cause.
func TestSesameError_Error_WithCause(t *testing.T) {
	cause := errors.New("inner cause")
	err := &SesameError{
		Kind:    ErrorKindDecryptionFailed,
		Message: "decrypt error",
		Cause:   cause,
	}

	msg := err.Error()
	if !strHas(msg, "decrypt error") {
		t.Errorf("Error() = %q, expected 'decrypt error'", msg)
	}
	if !strHas(msg, "inner cause") {
		t.Errorf("Error() = %q, expected 'inner cause'", msg)
	}
	if err.Unwrap() != cause {
		t.Error("Unwrap() should return the cause")
	}
}

// strHas is a simple substring check.
func strHas(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
