package fingerprint

import (
	"crypto/rand"
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/ecc"
	"github.com/jeremyhahn/go-libsignal/pkg/keys/identity"
)

// makeRandomKey generates a random identity key for testing.
func makeRandomKey(t *testing.T) *identity.Key {
	t.Helper()
	var keyBytes [32]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return identity.NewKey(ecc.NewDjbECPublicKey(keyBytes))
}

func TestCreateFor_InvalidIterations_BoundaryCheck(t *testing.T) {
	// computeFingerprint validates iterations independently; this tests the
	// generator's CreateFor path reachable via computeFingerprint with bad
	// iterations. Since NewNumericFingerprintGenerator validates iterations,
	// we call computeFingerprint directly.
	key := makeRandomKey(t)
	_, err := computeFingerprint(1, []byte("id"), key) // 1 is <= minIterations
	if err == nil {
		t.Fatal("expected error for iteration count = 1 (at boundary)")
	}
	var iterErr *InvalidIterationCountError
	if !asInvalidIterationCountError(err, &iterErr) {
		t.Fatalf("expected *InvalidIterationCountError, got %T: %v", err, err)
	}
	if iterErr.Count != 1 {
		t.Errorf("Count = %d, want 1", iterErr.Count)
	}
}

// TestCreateFor_MaxIterations_Boundary verifies the max iteration boundary.
func TestCreateFor_MaxIterations_Boundary(t *testing.T) {
	key := makeRandomKey(t)
	// maxIterations+1 should fail.
	_, err := computeFingerprint(maxIterations+1, []byte("id"), key)
	if err == nil {
		t.Fatal("expected error for iteration count exceeding maximum")
	}
	var iterErr *InvalidIterationCountError
	if !asInvalidIterationCountError(err, &iterErr) {
		t.Fatalf("expected *InvalidIterationCountError, got %T: %v", err, err)
	}
}

// TestCreateForMultiple_ErrorPropagatesFromRemoteKeys verifies the error path
// when remote key list is empty.
func TestCreateForMultiple_ErrorPropagatesFromRemoteKeys(t *testing.T) {
	gen, err := NewNumericFingerprintGenerator(1024)
	if err != nil {
		t.Fatalf("NewNumericFingerprintGenerator: %v", err)
	}

	localKey := makeRandomKey(t)

	// Empty remote keys should cause an error.
	_, err = gen.CreateForMultiple(1,
		[]byte("local-id"), []*identity.Key{localKey},
		[]byte("remote-id"), []*identity.Key{},
	)
	if err == nil {
		t.Fatal("expected error for empty remote keys")
	}
	if _, ok := err.(*ParsingError); !ok {
		t.Fatalf("expected *ParsingError, got %T: %v", err, err)
	}
}

// TestCreateForMultiple_EmptyLocalKeys verifies the error path
// when local key list is empty.
func TestCreateForMultiple_EmptyLocalKeys(t *testing.T) {
	gen, err := NewNumericFingerprintGenerator(1024)
	if err != nil {
		t.Fatalf("NewNumericFingerprintGenerator: %v", err)
	}

	remoteKey := makeRandomKey(t)

	_, err = gen.CreateForMultiple(1,
		[]byte("local-id"), []*identity.Key{},
		[]byte("remote-id"), []*identity.Key{remoteKey},
	)
	if err == nil {
		t.Fatal("expected error for empty local keys")
	}
	if _, ok := err.(*ParsingError); !ok {
		t.Fatalf("expected *ParsingError, got %T: %v", err, err)
	}
}

// TestCreateForMultiple_MultipleKeysSorted verifies that providing keys in
// different orders produces identical fingerprints (canonical sort).
func TestCreateForMultiple_MultipleKeysSorted(t *testing.T) {
	key1 := makeRandomKey(t)
	key2 := makeRandomKey(t)

	gen, err := NewNumericFingerprintGenerator(1024)
	if err != nil {
		t.Fatalf("NewNumericFingerprintGenerator: %v", err)
	}

	// Order 1: [key1, key2].
	fp1, err := gen.CreateForMultiple(1,
		[]byte("alice"), []*identity.Key{key1, key2},
		[]byte("bob"), []*identity.Key{key1, key2},
	)
	if err != nil {
		t.Fatalf("CreateForMultiple order1: %v", err)
	}

	// Order 2: [key2, key1] — should produce same fingerprint.
	fp2, err := gen.CreateForMultiple(1,
		[]byte("alice"), []*identity.Key{key2, key1},
		[]byte("bob"), []*identity.Key{key2, key1},
	)
	if err != nil {
		t.Fatalf("CreateForMultiple order2: %v", err)
	}

	if fp1.Display().DisplayText() != fp2.Display().DisplayText() {
		t.Error("key order should not affect fingerprint (canonical sort)")
	}
}

// TestComputeFingerprintMultiple_InvalidIterations verifies the iteration
// count validation path in computeFingerprintMultiple.
func TestComputeFingerprintMultiple_InvalidIterations(t *testing.T) {
	key := makeRandomKey(t)
	_, err := computeFingerprintMultiple(0, []byte("id"), []*identity.Key{key})
	if err == nil {
		t.Fatal("expected error for zero iteration count")
	}
	var iterErr *InvalidIterationCountError
	if !asInvalidIterationCountError(err, &iterErr) {
		t.Fatalf("expected *InvalidIterationCountError, got %T: %v", err, err)
	}
}

// TestComputeFingerprintMultiple_TooManyIterations verifies max boundary.
func TestComputeFingerprintMultiple_TooManyIterations(t *testing.T) {
	key := makeRandomKey(t)
	_, err := computeFingerprintMultiple(maxIterations+1, []byte("id"), []*identity.Key{key})
	if err == nil {
		t.Fatal("expected error for too many iterations")
	}
}

// asInvalidIterationCountError is a helper to extract *InvalidIterationCountError.
func asInvalidIterationCountError(err error, target **InvalidIterationCountError) bool {
	e, ok := err.(*InvalidIterationCountError)
	if ok {
		*target = e
	}
	return ok
}
