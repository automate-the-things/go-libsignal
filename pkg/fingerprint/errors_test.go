package fingerprint

import (
	"strings"
	"testing"
)

func TestFingerprintTooShortError_Error(t *testing.T) {
	err := &FingerprintTooShortError{Length: 10}
	msg := err.Error()
	if !strings.Contains(msg, "10") {
		t.Errorf("FingerprintTooShortError.Error() = %q, want to contain length 10", msg)
	}
	if !strings.Contains(msg, "30") {
		t.Errorf("FingerprintTooShortError.Error() = %q, want to mention minimum 30", msg)
	}
}
