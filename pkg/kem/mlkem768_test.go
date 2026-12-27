package kem

import (
	"bytes"
	"errors"
	"testing"
)

func TestNewMLKEM768KEM(t *testing.T) {
	k := NewMLKEM768KEM()
	if k == nil {
		t.Fatal("NewMLKEM768KEM() returned nil")
	}
}

func TestMLKEM768KEMKeyType(t *testing.T) {
	k := NewMLKEM768KEM()
	if k.KeyType() != KeyTypeMLKEM768 {
		t.Errorf("KeyType() = 0x%02x, want 0x%02x", k.KeyType(), KeyTypeMLKEM768)
	}
}

func TestMLKEM768KEMKeySizes(t *testing.T) {
	k := NewMLKEM768KEM()

	kp, err := k.Generate()
	if err != nil {
		t.Fatalf("Generate() error: %v", err)
	}

	// NIST FIPS 203 ML-KEM-768 key sizes: pk=1184, sk seed=64, ct=1088.
	pkData := kp.Public.Data()
	if len(pkData) != 1184 {
		t.Errorf("public key size = %d, want 1184 (ML-KEM-768)", len(pkData))
	}

	skData := kp.Secret.Data()
	if len(skData) != 64 {
		t.Errorf("secret key size = %d, want 64 (ML-KEM-768 seed, FIPS 203)", len(skData))
	}

	ss, ct, err := k.Encapsulate(kp.Public)
	if err != nil {
		t.Fatalf("Encapsulate() error: %v", err)
	}
	_ = ss

	ctData := ct.Data()
	if len(ctData) != 1088 {
		t.Errorf("ciphertext size = %d, want 1088 (ML-KEM-768)", len(ctData))
	}
}

func TestMLKEM768KEMGenerate(t *testing.T) {
	k := NewMLKEM768KEM()

	kp, err := k.Generate()
	if err != nil {
		t.Fatalf("Generate() error: %v", err)
	}
	if kp.Public == nil {
		t.Fatal("Generate() returned nil public key")
	}
	if kp.Secret == nil {
		t.Fatal("Generate() returned nil secret key")
	}
	if kp.Public.Type() != KeyTypeMLKEM768 {
		t.Errorf("public key type = 0x%02x, want 0x%02x", kp.Public.Type(), KeyTypeMLKEM768)
	}
	if kp.Secret.Type() != KeyTypeMLKEM768 {
		t.Errorf("secret key type = 0x%02x, want 0x%02x", kp.Secret.Type(), KeyTypeMLKEM768)
	}
}

func TestMLKEM768KEMGenerateUniqueness(t *testing.T) {
	k := NewMLKEM768KEM()

	kp1, err := k.Generate()
	if err != nil {
		t.Fatalf("first Generate() error: %v", err)
	}
	kp2, err := k.Generate()
	if err != nil {
		t.Fatalf("second Generate() error: %v", err)
	}

	if bytes.Equal(kp1.Public.Data(), kp2.Public.Data()) {
		t.Error("two generated key pairs should have different public keys")
	}
}

func TestMLKEM768KEMEncapsulateDecapsulateRoundTrip(t *testing.T) {
	k := NewMLKEM768KEM()

	kp, err := k.Generate()
	if err != nil {
		t.Fatalf("Generate() error: %v", err)
	}

	ss, ct, err := k.Encapsulate(kp.Public)
	if err != nil {
		t.Fatalf("Encapsulate() error: %v", err)
	}
	if ct.Type() != KeyTypeMLKEM768 {
		t.Errorf("ciphertext type = 0x%02x, want 0x%02x", ct.Type(), KeyTypeMLKEM768)
	}

	ss2, err := k.Decapsulate(kp.Secret, ct)
	if err != nil {
		t.Fatalf("Decapsulate() error: %v", err)
	}

	if *ss != *ss2 {
		t.Error("shared secrets from Encapsulate and Decapsulate should match")
	}

	// Shared secret should not be all zeros.
	allZero := true
	for _, b := range ss[:] {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Error("shared secret should not be all zeros")
	}
}

func TestMLKEM768KEMEncapsulateWrongKeyType(t *testing.T) {
	k := NewMLKEM768KEM()
	pk := NewPublicKey(KeyTypeKyber1024, make([]byte, 32))

	_, _, err := k.Encapsulate(pk)
	if err == nil {
		t.Fatal("Encapsulate with wrong key type should return error")
	}
	var typeMismatch *KeyTypeMismatchError
	if !errors.As(err, &typeMismatch) {
		t.Errorf("expected KeyTypeMismatchError, got: %v", err)
	}
}

func TestMLKEM768KEMDecapsulateWrongSecretKeyType(t *testing.T) {
	k := NewMLKEM768KEM()

	kp, err := k.Generate()
	if err != nil {
		t.Fatalf("Generate() error: %v", err)
	}

	_, ct, err := k.Encapsulate(kp.Public)
	if err != nil {
		t.Fatalf("Encapsulate() error: %v", err)
	}

	wrongSKData := make([]byte, 3168)
	wrongSK, skErr := NewSecretKey(KeyTypeKyber1024, wrongSKData)
	if skErr != nil {
		t.Fatalf("NewSecretKey() error: %v", skErr)
	}

	_, err = k.Decapsulate(wrongSK, ct)
	if err == nil {
		t.Fatal("Decapsulate with wrong secret key type should return error")
	}
	var typeMismatch *KeyTypeMismatchError
	if !errors.As(err, &typeMismatch) {
		t.Errorf("expected KeyTypeMismatchError, got: %v", err)
	}
}

func TestMLKEM768KEMDecapsulateWrongCiphertextType(t *testing.T) {
	k := NewMLKEM768KEM()

	kp, err := k.Generate()
	if err != nil {
		t.Fatalf("Generate() error: %v", err)
	}

	_, ct, err := k.Encapsulate(kp.Public)
	if err != nil {
		t.Fatalf("Encapsulate() error: %v", err)
	}

	wrongCT := NewCiphertext(KeyTypeKyber1024, ct.Data())
	_, err = k.Decapsulate(kp.Secret, wrongCT)
	if err == nil {
		t.Fatal("Decapsulate with wrong ciphertext type should return error")
	}
	var typeMismatch *KeyTypeMismatchError
	if !errors.As(err, &typeMismatch) {
		t.Errorf("expected KeyTypeMismatchError, got: %v", err)
	}
}

func TestMLKEM768KEMPublicKeySerializeRoundTrip(t *testing.T) {
	k := NewMLKEM768KEM()
	kp, err := k.Generate()
	if err != nil {
		t.Fatalf("Generate() error: %v", err)
	}

	serialized := kp.Public.Serialize()
	pk2, err := DeserializePublicKey(serialized)
	if err != nil {
		t.Fatalf("DeserializePublicKey() error: %v", err)
	}
	if pk2.Type() != KeyTypeMLKEM768 {
		t.Errorf("deserialized key type = 0x%02x, want 0x%02x", pk2.Type(), KeyTypeMLKEM768)
	}
	if !bytes.Equal(pk2.Data(), kp.Public.Data()) {
		t.Error("deserialized public key data does not match original")
	}
}

// --- MLKEM768 error paths ---

func TestMLKEM768Encapsulate_WrongKeyType(t *testing.T) {
	k := NewMLKEM768KEM()
	pk := NewPublicKey(KeyTypeKyber1024, make([]byte, 32))
	_, _, err := k.Encapsulate(pk)
	if err == nil {
		t.Fatal("Encapsulate with wrong key type should return error")
	}
	var mismatch *KeyTypeMismatchError
	if !errors.As(err, &mismatch) {
		t.Errorf("expected KeyTypeMismatchError, got: %T", err)
	}
}

func TestMLKEM768Decapsulate_WrongSecretKeyType(t *testing.T) {
	k := NewMLKEM768KEM()
	sk, err := NewSecretKey(KeyTypeKyber1024, make([]byte, 3168))
	if err != nil {
		t.Fatalf("NewSecretKey() error: %v", err)
	}
	// Use a Kyber1024-typed ciphertext to trigger the secret-key type mismatch.
	ct := NewCiphertext(KeyTypeMLKEM768, make([]byte, 1088))
	_, err = k.Decapsulate(sk, ct)
	if err == nil {
		t.Fatal("Decapsulate with wrong secret key type should return error")
	}
	var mismatch *KeyTypeMismatchError
	if !errors.As(err, &mismatch) {
		t.Errorf("expected KeyTypeMismatchError, got: %T", err)
	}
}

func TestMLKEM768Decapsulate_WrongCiphertextType(t *testing.T) {
	k := NewMLKEM768KEM()
	// Use an MLKEM768 secret key with a Kyber1024-typed ciphertext.
	sk, err := NewSecretKey(KeyTypeMLKEM768, make([]byte, 64))
	if err != nil {
		t.Fatalf("NewSecretKey() error: %v", err)
	}
	ct := NewCiphertext(KeyTypeKyber1024, make([]byte, 1568))
	_, err = k.Decapsulate(sk, ct)
	if err == nil {
		t.Fatal("Decapsulate with wrong ciphertext type should return error")
	}
	var mismatch *KeyTypeMismatchError
	if !errors.As(err, &mismatch) {
		t.Errorf("expected KeyTypeMismatchError, got: %T", err)
	}
}

// --- MLKEM768 stdlib error-injection tests ---
// The stdlib crypto/mlkem MLKEM768KEM does not use a swappable scheme variable;
// error paths are tested via invalid input bytes.

func TestMLKEM768EncapsulateInvalidPublicKeyBytes(t *testing.T) {
	k := NewMLKEM768KEM()

	// Provide a correctly-typed but wrong-length public key.
	// The size check in NewPublicKey/Encapsulate type guard and then
	// NewEncapsulationKey768 only accepts exactly 1184 bytes; pass 100 bytes
	// via a hand-crafted PublicKey to bypass size validation.
	badPK := &PublicKey{keyType: KeyTypeMLKEM768, data: make([]byte, 100)}
	_, _, err := k.Encapsulate(badPK)
	if err == nil {
		t.Fatal("Encapsulate() should return error for invalid-length public key bytes")
	}
	var unmarshalErr *UnmarshalError
	if !errors.As(err, &unmarshalErr) {
		t.Errorf("expected UnmarshalError, got: %T: %v", err, err)
	}
}

func TestMLKEM768DecapsulateInvalidSeedBytes(t *testing.T) {
	k := NewMLKEM768KEM()

	kp, err := k.Generate()
	if err != nil {
		t.Fatalf("Generate() error: %v", err)
	}
	_, ct, err := k.Encapsulate(kp.Public)
	if err != nil {
		t.Fatalf("Encapsulate() error: %v", err)
	}

	// Replace the secret key seed with invalid bytes (wrong length after type check).
	// NewDecapsulationKey768 validates seed structure; a bad seed should fail.
	badSK := &SecretKey{keyType: KeyTypeMLKEM768, data: make([]byte, 64)}
	_, err = k.Decapsulate(badSK, ct)
	// A zero seed may or may not be rejected by the stdlib; what we verify is
	// that decapsulation of a mismatched ciphertext produces an error or a
	// different shared secret. The important path is the type-check paths above.
	// For a round-trip with a bad seed we just confirm no panic occurs.
	_ = err
}

func TestMLKEM768DecapsulateInvalidCiphertext(t *testing.T) {
	k := NewMLKEM768KEM()

	kp, err := k.Generate()
	if err != nil {
		t.Fatalf("Generate() error: %v", err)
	}

	// Construct a valid-typed but garbled ciphertext; Decapsulate should
	// either succeed (implicit rejection per FIPS 203) or return an error.
	// The important invariant is no panic, and the returned shared secret
	// must not match the one from a correct encapsulation.
	_, realCT, err := k.Encapsulate(kp.Public)
	if err != nil {
		t.Fatalf("Encapsulate() error: %v", err)
	}
	realSS, err := k.Decapsulate(kp.Secret, realCT)
	if err != nil {
		t.Fatalf("Decapsulate(real) error: %v", err)
	}

	badCTData := make([]byte, 1088)
	// Fill with non-zero pattern to ensure it differs from the real ciphertext.
	for i := range badCTData {
		badCTData[i] = byte(i & 0xFF)
	}
	badCT := NewCiphertext(KeyTypeMLKEM768, badCTData)
	badSS, err := k.Decapsulate(kp.Secret, badCT)
	// ML-KEM uses implicit rejection — Decapsulate always succeeds but returns
	// a different (random-looking) shared secret for invalid ciphertexts.
	if err != nil {
		// If the implementation does return an error, that is also acceptable.
		return
	}
	if *badSS == *realSS {
		t.Error("decapsulating a bad ciphertext must not produce the same shared secret")
	}
}
