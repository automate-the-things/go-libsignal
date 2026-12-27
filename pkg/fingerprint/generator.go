package fingerprint

import (
	"bytes"
	"crypto/sha512"
	"sort"

	"github.com/jeremyhahn/go-libsignal/pkg/keys/identity"
)

const (
	// DefaultIterations is the standard number of SHA-512 iterations used
	// by the Signal Protocol for fingerprint generation.
	DefaultIterations = 5200

	// minIterations is the minimum allowed iteration count (exclusive).
	minIterations = 1

	// maxIterations is the maximum allowed iteration count (inclusive).
	maxIterations = 1_000_000
)

// fingerprintVersion is the 2-byte big-endian version prefix used in the
// initial SHA-512 hash iteration. This is version 0 (0x0000).
var fingerprintVersion = [2]byte{0x00, 0x00}

// NumericFingerprintGenerator produces numeric fingerprints for identity
// key verification. It implements the iterative SHA-512 hashing algorithm
// from the Signal Protocol specification.
type NumericFingerprintGenerator struct {
	iterations uint32
}

// NewNumericFingerprintGenerator creates a generator with the given iteration
// count, which must be between 2 and 1,000,000 inclusive; otherwise it
// returns an *InvalidIterationCountError. Use DefaultIterations (5200) for
// standard Signal Protocol behavior.
func NewNumericFingerprintGenerator(iterations uint32) (*NumericFingerprintGenerator, error) {
	if err := checkIterations(iterations); err != nil {
		return nil, err
	}
	return &NumericFingerprintGenerator{iterations: iterations}, nil
}

// CreateFor generates a Fingerprint containing both a displayable 60-digit
// numeric string and a scannable protobuf-encoded fingerprint.
//
// The version parameter is encoded in the scannable fingerprint and used for
// version matching during comparison. The display fingerprint is independent
// of the version parameter.
//
// Each identity key is hashed through an iterative SHA-512 computation:
//
//	iteration 0: SHA-512(version_bytes || key || stable_id || key)
//	iteration i: SHA-512(previous_hash || key)
//
// The first 30 bytes of the hash are used for the displayable fingerprint.
// The first 32 bytes are used for the scannable fingerprint.
func (g *NumericFingerprintGenerator) CreateFor(
	version uint32,
	localStableID []byte,
	localKey *identity.Key,
	remoteStableID []byte,
	remoteKey *identity.Key,
) (*Fingerprint, error) {
	localHash, err := computeFingerprint(g.iterations, localStableID, localKey)
	if err != nil {
		return nil, err
	}
	remoteHash, err := computeFingerprint(g.iterations, remoteStableID, remoteKey)
	if err != nil {
		return nil, err
	}

	display, err := NewDisplay(localHash, remoteHash)
	if err != nil {
		return nil, err
	}
	scannable := newScannable(version, localHash, remoteHash)

	return NewFingerprint(display, scannable), nil
}

// CreateForMultiple generates a Fingerprint for multiple identity keys per
// party. This is used when a party has multiple identity keys (e.g., across
// devices). The keys are sorted by serialized form and concatenated before
// hashing, so their input order does not matter. Each party needs at least
// one key; otherwise it returns a *ParsingError.
func (g *NumericFingerprintGenerator) CreateForMultiple(
	version uint32,
	localStableID []byte,
	localKeys []*identity.Key,
	remoteStableID []byte,
	remoteKeys []*identity.Key,
) (*Fingerprint, error) {
	localHash, err := computeFingerprintMultiple(g.iterations, localStableID, localKeys)
	if err != nil {
		return nil, err
	}
	remoteHash, err := computeFingerprintMultiple(g.iterations, remoteStableID, remoteKeys)
	if err != nil {
		return nil, err
	}

	display, err := NewDisplay(localHash, remoteHash)
	if err != nil {
		return nil, err
	}
	scannable := newScannable(version, localHash, remoteHash)

	return NewFingerprint(display, scannable), nil
}

// checkIterations rejects iteration counts outside (minIterations, maxIterations].
func checkIterations(iterations uint32) error {
	if iterations <= minIterations || iterations > maxIterations {
		return &InvalidIterationCountError{Count: iterations}
	}
	return nil
}

// computeFingerprint performs the iterative SHA-512 hash computation for a
// single identity key.
func computeFingerprint(iterations uint32, stableID []byte, key *identity.Key) ([]byte, error) {
	if err := checkIterations(iterations); err != nil {
		return nil, err
	}

	return iterateHash(iterations, stableID, key.Serialize()), nil
}

// iterateHash runs the iterative SHA-512 computation over the serialized key
// bytes. iterations must already be checked.
func iterateHash(iterations uint32, stableID, keyBytes []byte) []byte {
	// Iteration 0: SHA-512(version_bytes || key_bytes || stable_id || key_bytes)
	h := sha512.New()
	h.Write(fingerprintVersion[:])
	h.Write(keyBytes)
	h.Write(stableID)
	h.Write(keyBytes)
	buf := h.Sum(nil)

	// Iterations 1..N-1: SHA-512(previous_hash || key_bytes)
	for i := uint32(1); i < iterations; i++ {
		h.Reset()
		h.Write(buf)
		h.Write(keyBytes)
		buf = h.Sum(buf[:0])
	}

	return buf
}

// computeFingerprintMultiple performs the iterative SHA-512 hash computation
// for multiple identity keys. The keys are sorted by serialized form,
// then their bytes are concatenated.
func computeFingerprintMultiple(iterations uint32, stableID []byte, keys []*identity.Key) ([]byte, error) {
	if err := checkIterations(iterations); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, &ParsingError{Detail: "no identity keys provided"}
	}

	// Copy the slice to avoid mutating the caller's input during sort.
	sorted := make([]*identity.Key, len(keys))
	copy(sorted, keys)
	sort.Slice(sorted, func(i, j int) bool {
		return bytes.Compare(sorted[i].Serialize(), sorted[j].Serialize()) < 0
	})
	keys = sorted

	// Concatenate all key bytes.
	var allKeyBytes []byte
	for _, k := range keys {
		allKeyBytes = append(allKeyBytes, k.Serialize()...)
	}

	return iterateHash(iterations, stableID, allKeyBytes), nil
}
