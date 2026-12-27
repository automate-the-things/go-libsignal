package incrementalmac

import (
	"testing"
)

func TestErrorMessages(t *testing.T) {
	// Verify typed errors have meaningful messages.
	errors := []*Error{
		ErrChunkSizeTooSmall,
		ErrChunkSizeTooLarge,
		ErrMACMismatch,
		ErrTooFewMACs,
		ErrUnconsumedMACs,
		ErrAlreadyFinalized,
	}
	for _, e := range errors {
		if e.Error() == "" {
			t.Error("error message should not be empty")
		}
	}
}
