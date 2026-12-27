package devicetransfer

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// --- Error type tests ---

func TestError_Is_MatchingKind(t *testing.T) {
	err := newKeyGenerationError(fmt.Errorf("some cause"))
	if !errors.Is(err, ErrKeyGeneration) {
		t.Error("expected errors.Is to match ErrKeyGeneration")
	}
}

func TestError_Is_DifferentKind(t *testing.T) {
	err := newKeyGenerationError(fmt.Errorf("some cause"))
	if errors.Is(err, ErrCertCreation) {
		t.Error("expected errors.Is to NOT match ErrCertCreation")
	}
}

func TestError_Is_NonErrorTarget(t *testing.T) {
	err := newKeyGenerationError(fmt.Errorf("some cause"))
	if errors.Is(err, fmt.Errorf("random error")) {
		t.Error("expected errors.Is to NOT match a non-*Error target")
	}
}

func TestError_Unwrap_WithWrappedError(t *testing.T) {
	cause := fmt.Errorf("root cause")
	err := newKeyGenerationError(cause)
	unwrapped := errors.Unwrap(err)
	if unwrapped != cause {
		t.Errorf("Unwrap = %v, want %v", unwrapped, cause)
	}
}

func TestError_Unwrap_NilInner(t *testing.T) {
	err := newKeyParsingError("just a cause string")
	unwrapped := errors.Unwrap(err)
	if unwrapped != nil {
		t.Errorf("Unwrap = %v, want nil", unwrapped)
	}
}

func TestError_Error_AllKinds(t *testing.T) {
	tests := []struct {
		name     string
		err      *Error
		contains string
	}{
		{
			name:     "KeyGeneration with wrapped error",
			err:      newKeyGenerationError(fmt.Errorf("gen fail")),
			contains: "failed to generate RSA key: gen fail",
		},
		{
			name:     "KeyParsing with cause string",
			err:      newKeyParsingError("bad format"),
			contains: "failed to parse private key: bad format",
		},
		{
			name:     "KeyParsing with wrapped error",
			err:      newKeyParsingErrorWrap(fmt.Errorf("parse fail")),
			contains: "failed to parse private key: parse fail",
		},
		{
			name:     "CertCreation with wrapped error",
			err:      newCertCreationError(fmt.Errorf("cert fail")),
			contains: "failed to create certificate: cert fail",
		},
		{
			name:     "PEMDecode bare",
			err:      &Error{kind: errPEMDecode},
			contains: "failed to decode PEM block",
		},
		{
			name:     "UnsupportedFormat with cause",
			err:      newUnsupportedFormatError("42"),
			contains: "unsupported key format: 42",
		},
		{
			name:     "Unknown kind",
			err:      &Error{kind: errorKind(999)},
			contains: "unknown error",
		},
		{
			name:     "KeyGeneration bare sentinel",
			err:      ErrKeyGeneration,
			contains: "failed to generate RSA key",
		},
		{
			name:     "CertCreation bare sentinel",
			err:      ErrCertCreation,
			contains: "failed to create certificate",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := tc.err.Error()
			if !strings.HasPrefix(msg, "devicetransfer: ") {
				t.Errorf("error message missing prefix: %q", msg)
			}
			if !strings.Contains(msg, tc.contains) {
				t.Errorf("error message %q does not contain %q", msg, tc.contains)
			}
		})
	}
}

func TestError_Is_AllSentinels(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		sentinel error
		want     bool
	}{
		{"KeyGeneration matches", newKeyGenerationError(nil), ErrKeyGeneration, true},
		{"KeyParsing matches", newKeyParsingError("x"), ErrKeyParsing, true},
		{"CertCreation matches", newCertCreationError(nil), ErrCertCreation, true},
		{"PEMDecode matches", &Error{kind: errPEMDecode}, ErrPEMDecode, true},
		{"UnsupportedFormat matches", newUnsupportedFormatError("x"), ErrUnsupportedFormat, true},
		{"KeyGen does not match KeyParsing", newKeyGenerationError(nil), ErrKeyParsing, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := errors.Is(tc.err, tc.sentinel)
			if got != tc.want {
				t.Errorf("errors.Is(%v, %v) = %v, want %v", tc.err, tc.sentinel, got, tc.want)
			}
		})
	}
}

func TestNewCertCreationError(t *testing.T) {
	cause := fmt.Errorf("underlying cause")
	err := newCertCreationError(cause)
	if err.kind != errCertCreation {
		t.Errorf("kind = %v, want errCertCreation", err.kind)
	}
	if err.err != cause {
		t.Error("expected wrapped error to be the cause")
	}
}

// --- Verify errors.Is works through errors.As chain ---

func TestError_ErrorsAs(t *testing.T) {
	err := newCertCreationError(fmt.Errorf("inner"))
	var dtErr *Error
	if !errors.As(err, &dtErr) {
		t.Fatal("expected errors.As to succeed for *Error")
	}
	if dtErr.kind != errCertCreation {
		t.Errorf("kind = %v, want errCertCreation", dtErr.kind)
	}
}

// TestErrInvalidKeySize_ErrorMessage verifies the error message content.
func TestErrInvalidKeySize_ErrorMessage(t *testing.T) {
	err := newInvalidKeySizeError("1024 bits requested, minimum is 2048")
	if !errors.Is(err, ErrInvalidKeySize) {
		t.Error("expected errors.Is to match ErrInvalidKeySize")
	}
	msg := err.Error()
	if !strings.Contains(msg, "key size below minimum") {
		t.Errorf("error message %q does not contain expected text", msg)
	}
	if !strings.Contains(msg, "1024") {
		t.Errorf("error message %q does not contain cause detail", msg)
	}
}
