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
