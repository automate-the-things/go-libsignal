package fingerprint

import (
	"testing"
)

func TestNewDisplay_LocalTooShort(t *testing.T) {
	local := make([]byte, 10)  // too short
	remote := make([]byte, 64) // valid

	_, err := NewDisplay(local, remote)
	if err == nil {
		t.Fatal("expected error when local fingerprint is too short")
	}
	fpErr, ok := err.(*FingerprintTooShortError)
	if !ok {
		t.Fatalf("expected *FingerprintTooShortError, got %T: %v", err, err)
	}
	// shortest is min(10, 64) = 10.
	if fpErr.Length != 10 {
		t.Errorf("FingerprintTooShortError.Length = %d, want 10", fpErr.Length)
	}
}

func TestNewDisplay_RemoteTooShort(t *testing.T) {
	local := make([]byte, 64)
	remote := make([]byte, 5) // too short

	_, err := NewDisplay(local, remote)
	if err == nil {
		t.Fatal("expected error when remote fingerprint is too short")
	}
	fpErr, ok := err.(*FingerprintTooShortError)
	if !ok {
		t.Fatalf("expected *FingerprintTooShortError, got %T: %v", err, err)
	}
	// shortest is min(64, 5) = 5.
	if fpErr.Length != 5 {
		t.Errorf("FingerprintTooShortError.Length = %d, want 5", fpErr.Length)
	}
}

func TestNewDisplay_BothTooShort_ReportsShortest(t *testing.T) {
	local := make([]byte, 20)
	remote := make([]byte, 15) // remote is shorter

	_, err := NewDisplay(local, remote)
	if err == nil {
		t.Fatal("expected error when both are too short")
	}
	fpErr, ok := err.(*FingerprintTooShortError)
	if !ok {
		t.Fatalf("expected *FingerprintTooShortError, got %T: %v", err, err)
	}
	if fpErr.Length != 15 {
		t.Errorf("FingerprintTooShortError.Length = %d, want 15 (remote is shortest)", fpErr.Length)
	}
}
