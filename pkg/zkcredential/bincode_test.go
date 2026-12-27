package zkcredential

import (
	"errors"
	"testing"
)

// TestReadBincodeU64Len_OutOfBounds verifies that ReadBincodeU64Len returns a
// typed error (never panics) when off+8 > len(data), making the exported API
// safe for external callers. Matches the rule that security-library exported
// functions must be panic-free on invalid input.
func TestReadBincodeU64Len_OutOfBounds(t *testing.T) {
	data := []byte{0x01, 0x02, 0x03} // only 3 bytes; off+8 = 8 > 3

	_, err := ReadBincodeU64Len(data, 0, 1, "field")
	if err == nil {
		t.Fatal("expected error for off+8 > len(data), got nil")
	}
	var encErr *ErrInvalidEncoding
	if !errors.As(err, &encErr) {
		t.Errorf("expected *ErrInvalidEncoding, got %T: %v", err, err)
	}
}

// TestReadBincodeU64Len_NegativeOff verifies that a negative offset returns
// a typed error rather than panicking.
func TestReadBincodeU64Len_NegativeOff(t *testing.T) {
	data := make([]byte, 16)

	_, err := ReadBincodeU64Len(data, -1, 1, "field")
	if err == nil {
		t.Fatal("expected error for negative off, got nil")
	}
	var encErr *ErrInvalidEncoding
	if !errors.As(err, &encErr) {
		t.Errorf("expected *ErrInvalidEncoding, got %T: %v", err, err)
	}
}

// TestReadBincodeU64Len_ValidSmall verifies that a well-formed call returns the
// correct length and no error, confirming existing callers continue to work.
func TestReadBincodeU64Len_ValidSmall(t *testing.T) {
	data := make([]byte, 8+5) // 8-byte prefix encoding 5, plus 5 payload bytes
	data[0] = 5               // LE u64 = 5

	n, err := ReadBincodeU64Len(data, 0, 1, "field")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != 5 {
		t.Errorf("expected 5, got %d", n)
	}
}
