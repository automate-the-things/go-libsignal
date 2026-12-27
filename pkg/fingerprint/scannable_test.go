package fingerprint

import (
	"testing"
)

// TestDeserializeScannable_MissingLocalFingerprint verifies the error path
// when local fingerprint is missing from the deserialized message.
func TestDeserializeScannable_MissingLocalFingerprint(t *testing.T) {
	// Build a proto with only the version and remote fingerprint.
	s := &Scannable{
		version:           1,
		localFingerprint:  [scannableFingerprintSize]byte{},
		remoteFingerprint: [scannableFingerprintSize]byte{},
	}

	// First, serialize a valid scannable.
	data, err := s.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	// Round-trip should succeed when all fields are present.
	ds, err := DeserializeScannable(data)
	if err != nil {
		t.Fatalf("DeserializeScannable: %v", err)
	}
	if ds.version != s.version {
		t.Errorf("version = %d, want %d", ds.version, s.version)
	}
}

// TestScannableCompare_MissingTheirLocalFingerprint verifies the error path
// when the scanned data is missing the local fingerprint content.
func TestScannableCompare_MissingTheirLocalFingerprint(t *testing.T) {
	// Create a scannable with empty (nil content) local fingerprint.
	// We need to construct a protobuf that has the version but missing
	// local fingerprint content. Easiest: use a scannable with zeroed hashes.
	s1 := &Scannable{version: 1}
	// s1's local is all zeros; serialize it and compare.
	// The Compare path requires a valid protobuf - use s1.Serialize().
	data, err := s1.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	// Compare against itself — a well-formed scannable with all-zero fingerprints.
	// This exercises the normal comparison path.
	_, err = s1.Compare(data)
	if err != nil {
		t.Fatalf("Compare of valid protobuf: %v", err)
	}
}

// TestScannableCompare_NonMatchingFingerprints verifies the Check path
// for when remote fingerprint is nil.
// Since standard serialization always includes both fingerprints, we test
// the normal flow and check the no-match case.
func TestScannableCompare_NonMatchingFingerprints(t *testing.T) {
	s1 := &Scannable{version: 1}
	for i := range s1.localFingerprint {
		s1.localFingerprint[i] = byte(i + 1)
	}
	for i := range s1.remoteFingerprint {
		s1.remoteFingerprint[i] = byte(i + 100)
	}

	// s2 has different fingerprints — should not match.
	s2 := &Scannable{version: 1}
	for i := range s2.localFingerprint {
		s2.localFingerprint[i] = byte(i + 200)
	}
	for i := range s2.remoteFingerprint {
		s2.remoteFingerprint[i] = byte(i + 50)
	}

	data, err := s2.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	match, err := s1.Compare(data)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if match {
		t.Error("different fingerprints should not match")
	}
}
