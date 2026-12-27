package svr

import (
	"errors"
	"strings"
	"testing"
)

func TestResponseStatusString(t *testing.T) {
	tests := []struct {
		status ResponseStatus
		want   string
	}{
		{StatusUnset, "UNSET"},
		{StatusOK, "OK"},
		{StatusInvalidRequest, "INVALID_REQUEST"},
		{StatusMissing, "MISSING"},
		{StatusError, "ERROR"},
		{StatusRestore1Missing, "RESTORE1_MISSING"},
		{StatusVersionMismatch, "VERSION_MISMATCH"},
		{StatusNotRotating, "NOT_ROTATING"},
		{StatusAlreadyRotating, "ALREADY_ROTATING"},
		{StatusMerkleFailure, "MERKLE_FAILURE"},
		{StatusDuplicateVersion, "DUPLICATE_VERSION"},
		{ResponseStatus(99), "UNKNOWN(99)"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := tt.status.String()
			if got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestErrorMessages(t *testing.T) {
	tests := []struct {
		name string
		err  *Error
		want string
	}{
		{"bad data", ErrBadData, "invalid protobuf"},
		{"bad response", ErrBadResponse, "unexpected or missing"},
		{"no usable version", ErrNoUsableVersion, "no auth version"},
		{"num servers", newNumServersError(3, 2), "inputs 2"},
		{"bad status", newBadResponseStatusError(StatusMissing), "MISSING"},
		{"restore failed", newRestoreFailedError(5), "5 tries remaining"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := tt.err.Error()
			if !strings.Contains(msg, tt.want) {
				t.Errorf("Error() = %q, want substring %q", msg, tt.want)
			}
		})
	}
}

func TestErrorIs(t *testing.T) {
	t.Run("matching kind", func(t *testing.T) {
		err := &Error{kind: errBadData}
		if !errors.Is(err, ErrBadData) {
			t.Error("expected errors.Is to match ErrBadData")
		}
	})

	t.Run("different kind", func(t *testing.T) {
		err := &Error{kind: errBadData}
		if errors.Is(err, ErrBadResponse) {
			t.Error("expected errors.Is to not match ErrBadResponse")
		}
	})

	t.Run("non Error target", func(t *testing.T) {
		err := &Error{kind: errBadData}
		if errors.Is(err, errors.New("other")) {
			t.Error("expected errors.Is to not match non-Error")
		}
	})

	t.Run("restore failed matches", func(t *testing.T) {
		err1 := newRestoreFailedError(3)
		err2 := newRestoreFailedError(7)
		if !errors.Is(err1, err2) {
			t.Error("expected errors.Is to match by kind regardless of tries")
		}
	})
}

func TestErrorDefaultKind(t *testing.T) {
	err := &Error{}
	msg := err.Error()
	if !strings.Contains(msg, "unknown") {
		t.Errorf("Error() = %q, want 'unknown'", msg)
	}
}

// TestSentinelErrorsIs verifies that ErrNumServers, ErrRestoreFailed, and
// ErrBadResponseStatus act as correct errors.Is sentinels for dynamically
// constructed errors of the same kind.
func TestSentinelErrorsIs(t *testing.T) {
	t.Run("ErrNumServers matches newNumServersError", func(t *testing.T) {
		err := newNumServersError(3, 2)
		if !isErrKind(err, ErrNumServers) {
			t.Error("expected errors.Is to match ErrNumServers")
		}
	})

	t.Run("ErrRestoreFailed matches newRestoreFailedError", func(t *testing.T) {
		err := newRestoreFailedError(7)
		if !isErrKind(err, ErrRestoreFailed) {
			t.Error("expected errors.Is to match ErrRestoreFailed")
		}
		// Verify tries-remaining is accessible.
		if err.TriesRemaining() != 7 {
			t.Errorf("TriesRemaining() = %d, want 7", err.TriesRemaining())
		}
	})

	t.Run("ErrBadResponseStatus matches newBadResponseStatusError", func(t *testing.T) {
		err := newBadResponseStatusError(StatusMissing)
		if !isErrKind(err, ErrBadResponseStatus) {
			t.Error("expected errors.Is to match ErrBadResponseStatus")
		}
		// Verify status is accessible.
		if err.Status() != StatusMissing {
			t.Errorf("Status() = %v, want MISSING", err.Status())
		}
	})

	t.Run("sentinels do not cross-match", func(t *testing.T) {
		if isErrKind(ErrNumServers, ErrRestoreFailed) {
			t.Error("ErrNumServers should not match ErrRestoreFailed")
		}
		if isErrKind(ErrRestoreFailed, ErrBadResponseStatus) {
			t.Error("ErrRestoreFailed should not match ErrBadResponseStatus")
		}
	})
}

// isErrKind is a helper that calls err.Is(target) via the Error.Is method.
func isErrKind(err, target *Error) bool {
	return err.Is(target)
}

func TestError_StatusAndTriesRemaining(t *testing.T) {
	e := newBadResponseStatusError(StatusMissing)
	if e.Status() != StatusMissing {
		t.Errorf("Status() = %v, want %v", e.Status(), StatusMissing)
	}

	e2 := newRestoreFailedError(7)
	if e2.TriesRemaining() != 7 {
		t.Errorf("TriesRemaining() = %d, want 7", e2.TriesRemaining())
	}
}

// TestErrorMessages_AllKinds_WithCause checks the Error.Error() message of every
// known kind when the error carries a cause.
func TestErrorMessages_AllKinds_WithCause(t *testing.T) {
	inner := errors.New("inner cause")
	tests := []struct {
		name    string
		err     *Error
		wantSub string
	}{
		{
			name:    "cipher create with cause",
			err:     &Error{kind: errCipherCreate, cause: inner},
			wantSub: "create cipher: inner cause",
		},
		{
			name:    "decryption with cause",
			err:     &Error{kind: errDecryption, cause: inner},
			wantSub: "decryption failed: inner cause",
		},
		{
			name:    "secret size",
			err:     &Error{kind: errSecretSize, detail: "got 10, want 32"},
			wantSub: "wrong size",
		},
		{
			name:    "cipher create without cause",
			err:     &Error{kind: errCipherCreate},
			wantSub: "create cipher",
		},
		{
			name:    "decryption without cause",
			err:     &Error{kind: errDecryption},
			wantSub: "decryption failed",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := tc.err.Error()
			if !containsStr(msg, tc.wantSub) {
				t.Errorf("Error() = %q, expected substring %q", msg, tc.wantSub)
			}
		})
	}
}

// TestError_Unwrap verifies Error.Unwrap returns the cause.
func TestError_Unwrap(t *testing.T) {
	inner := errors.New("root cause")
	e := &Error{kind: errBadData, cause: inner}

	if e.Unwrap() != inner {
		t.Error("Unwrap() should return the inner cause")
	}

	e2 := &Error{kind: errBadData}
	if e2.Unwrap() != nil {
		t.Error("Unwrap() should return nil when no cause")
	}
}

// containsStr is a simple case-sensitive substring check.
func containsStr(s, sub string) bool {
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
