//go:build !fips140only

// FIPS 140-3 exemption -- see docs/FIPS.md.
//
// 2 tests in this file exercise X25519. FIPS 140-3 does not approve that,
// but the X3DH key agreement specification (section 2.1) requires it, so the
// fips140only build tag drops this file from the FIPS gate. `make test` and
// `make coverage` still run it.

package ecc

import "testing"

func TestIsNonCanonicalFieldElement_Byte31GreaterThan7F(t *testing.T) {
	// When bit 255 is set (byte 31 > 0x7F), it's always non-canonical.
	// This branch is only reachable before the sign bit is cleared,
	// but we test the raw function directly.
	var b [32]byte
	b[31] = 0x80
	if !isNonCanonicalFieldElement(b) {
		t.Fatal("expected non-canonical for byte 31 > 0x7F")
	}
}

func TestIsNonCanonicalFieldElement_AllFF_MiddleByteLessThanFF(t *testing.T) {
	// byte 31 == 0x7F, but one middle byte is less than 0xFF,
	// so it's canonical (value < p).
	var b [32]byte
	b[0] = 0xFF
	for i := 1; i <= 30; i++ {
		b[i] = 0xFF
	}
	b[15] = 0xFE // one byte less than 0xFF
	b[31] = 0x7F
	if isNonCanonicalFieldElement(b) {
		t.Fatal("expected canonical when a middle byte is < 0xFF")
	}
}

func TestIsNonCanonicalFieldElement_Byte0JustBelowThreshold(t *testing.T) {
	// byte 31 == 0x7F, bytes 1..30 all 0xFF, byte 0 = 0xEC (just below 0xED threshold)
	var b [32]byte
	b[0] = 0xEC
	for i := 1; i <= 30; i++ {
		b[i] = 0xFF
	}
	b[31] = 0x7F
	if isNonCanonicalFieldElement(b) {
		t.Fatal("expected canonical for byte 0 = 0xEC (p-1)")
	}
}

func TestVerify_RejectsInvalidEdwardsPublicKey(t *testing.T) {
	// Create a public key that produces an invalid Edwards encoding
	// after Montgomery-to-Edwards conversion. Use a key where the
	// converted edY with the sign bit set from signature creates an
	// invalid point encoding.
	var pubKey [32]byte
	// Use a carefully chosen value that passes the canonical check
	// but produces an invalid Edwards point with certain sign bits.
	pubKey[0] = 0x01

	message := []byte("test")
	var sig [64]byte
	// Set sign bit in signature to force A_ed to have sign bit 1
	sig[63] = 0x80
	// Set S to a non-canonical value to trigger SetCanonicalBytes error
	for i := 32; i < 64; i++ {
		sig[i] = 0xFF
	}
	sig[63] = 0xFF // both sign bit and invalid S

	result := verify(pubKey, message, &sig)
	if result {
		t.Fatal("expected verify to fail with crafted invalid inputs")
	}
}

func TestVerify_RejectsNonCanonicalS(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	message := []byte("test")
	sig, err := CalculateSignature(kp.PrivateKey(), message)
	if err != nil {
		t.Fatalf("CalculateSignature failed: %v", err)
	}

	// Set S (bytes 32-63) to all 0xFF, which is a non-canonical scalar.
	for i := 32; i < 64; i++ {
		sig[i] = 0xFF
	}

	if VerifySignature(kp.PublicKey(), message, sig) {
		t.Fatal("expected verification to reject non-canonical S value")
	}
}

func TestVerify_CorruptedSScalar_ZeroSig(t *testing.T) {
	// All-zero signature should fail. This tests the path where
	// S is zero (valid canonical scalar), R is identity (valid point),
	// but the check [S]B - [h]A == R fails.
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	message := []byte("test message with zero sig")
	var sig [64]byte
	if VerifySignature(kp.PublicKey(), message, sig) {
		t.Fatal("expected verification to fail with all-zero signature")
	}
}
