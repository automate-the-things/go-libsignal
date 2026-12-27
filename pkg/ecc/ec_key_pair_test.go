//go:build !fips140only

// FIPS 140-3 exemption -- see docs/FIPS.md.
//
// 1 tests in this file exercise X25519. FIPS 140-3 does not approve that,
// but the X3DH key agreement specification (section 2.1) requires it, so the
// fips140only build tag drops this file from the FIPS gate. `make test` and
// `make coverage` still run it.

package ecc

import "testing"

// TestECKeyPair_ZeroizePrivateKey_NilKey verifies that ZeroizePrivateKey does
// not panic when the private key is nil.
func TestECKeyPair_ZeroizePrivateKey_NilKey(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	// Replace private key with nil directly.
	kp.privateKey = nil
	// Must not panic.
	kp.ZeroizePrivateKey()
}

// TestECKeyPair_ZeroizePrivateKey_DjbKey verifies that ZeroizePrivateKey
// zeroizes a DjbECPrivateKey (unguarded path in the switch).
func TestECKeyPair_ZeroizePrivateKey_DjbKey(t *testing.T) {
	var rawKey [32]byte
	for i := range rawKey {
		rawKey[i] = byte(i + 1)
	}
	djbKey := NewDjbECPrivateKey(rawKey)
	pubKey := NewDjbECPublicKey([32]byte{})
	kp := NewECKeyPair(pubKey, djbKey)

	kp.ZeroizePrivateKey()

	// After zeroization, all bytes should be zero.
	serialized := kp.PrivateKey().Serialize()
	for i, b := range serialized {
		if b != 0 {
			t.Errorf("private key byte[%d] = %d after zeroize, want 0", i, b)
		}
	}
}
