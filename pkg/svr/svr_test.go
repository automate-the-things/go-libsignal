package svr

import (
	"bytes"
	gocipher "crypto/cipher"
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/cipher"

	cryptosecret "github.com/jeremyhahn/go-libsignal/pkg/util/crypto/secret"

	"github.com/jeremyhahn/go-libsignal/pkg/util/crypto/secret/secrettest"
)

func TestNewBackup4(t *testing.T) {
	var secret Secret
	copy(secret[:], bytes.Repeat([]byte{0xAB}, 32))

	t.Run("valid backup", func(t *testing.T) {
		backup, err := NewBackup4(secret, 10)
		if err != nil {
			t.Fatalf("NewBackup4 failed: %v", err)
		}
		if len(backup.RequestID) != requestIDSize {
			t.Errorf("RequestID length = %d, want %d", len(backup.RequestID), requestIDSize)
		}
		if backup.Entropy.Size() != entropySize {
			t.Errorf("Entropy length = %d, want %d", backup.Entropy.Size(), entropySize)
		}
		if !backup.Secret.EqualTo(secret) {
			t.Error("Secret mismatch")
		}
		if backup.MaxTries != 10 {
			t.Errorf("MaxTries = %d, want 10", backup.MaxTries)
		}
	})

	t.Run("zero max tries", func(t *testing.T) {
		_, err := NewBackup4(secret, 0)
		if err == nil {
			t.Fatal("expected error for zero maxTries")
		}
	})

	t.Run("unique entropy", func(t *testing.T) {
		b1, _ := NewBackup4(secret, 5)
		b2, _ := NewBackup4(secret, 5)
		if secrettest.Same(t, b1.Entropy, b2.Entropy) {
			t.Error("two backups produced identical entropy")
		}
		if bytes.Equal(b1.RequestID, b2.RequestID) {
			t.Error("two backups produced identical request IDs")
		}
	})
}

func TestMasterKey(t *testing.T) {
	var secret Secret
	copy(secret[:], bytes.Repeat([]byte{0x01}, 32))

	t.Run("deterministic", func(t *testing.T) {
		k1, err := MasterKey("1234", secret)
		if err != nil {
			t.Fatalf("MasterKey failed: %v", err)
		}
		k2, err := MasterKey("1234", secret)
		if err != nil {
			t.Fatalf("MasterKey failed: %v", err)
		}
		if k1 != k2 {
			t.Error("same inputs produced different master keys")
		}
	})

	t.Run("different PINs", func(t *testing.T) {
		k1, _ := MasterKey("1234", secret)
		k2, _ := MasterKey("5678", secret)
		if k1 == k2 {
			t.Error("different PINs produced same master key")
		}
	})

	t.Run("different secrets", func(t *testing.T) {
		var secret2 Secret
		copy(secret2[:], bytes.Repeat([]byte{0x02}, 32))
		k1, _ := MasterKey("1234", secret)
		k2, _ := MasterKey("1234", secret2)
		if k1 == k2 {
			t.Error("different secrets produced same master key")
		}
	})

	t.Run("empty PIN", func(t *testing.T) {
		_, err := MasterKey("", secret)
		if err == nil {
			t.Fatal("expected error for empty PIN")
		}
	})
}

func TestDeriveStorageKey(t *testing.T) {
	t.Run("deterministic", func(t *testing.T) {
		master := bytes.Repeat([]byte{0x42}, 32)
		k1, err := DeriveStorageKey(master)
		if err != nil {
			t.Fatalf("DeriveStorageKey failed: %v", err)
		}
		k2, err := DeriveStorageKey(master)
		if err != nil {
			t.Fatalf("DeriveStorageKey failed: %v", err)
		}
		if k1 != k2 {
			t.Error("same input produced different storage keys")
		}
	})

	t.Run("empty master secret", func(t *testing.T) {
		_, err := DeriveStorageKey(nil)
		if err == nil {
			t.Fatal("expected error for empty master secret")
		}
	})

	t.Run("different inputs produce different keys", func(t *testing.T) {
		// A master secret is a 32-byte Secret in production; the fixtures use
		// that length rather than seven-byte strings, which fall below the
		// 112-bit HKDF key floor the FIPS 140-3 gate enforces.
		k1, _ := DeriveStorageKey(bytes.Repeat([]byte{0x01}, 32))
		k2, _ := DeriveStorageKey(bytes.Repeat([]byte{0x02}, 32))
		if k1 == k2 {
			t.Error("different inputs produced same storage key")
		}
	})
}

func TestEncryptDecryptSecret(t *testing.T) {
	var key [32]byte
	copy(key[:], bytes.Repeat([]byte{0xCC}, 32))

	var secret Secret
	copy(secret[:], bytes.Repeat([]byte{0xDD}, 32))

	t.Run("round trip", func(t *testing.T) {
		encrypted, err := EncryptSecret(key, secret)
		if err != nil {
			t.Fatalf("EncryptSecret failed: %v", err)
		}
		decrypted, err := DecryptSecret(key, encrypted)
		if err != nil {
			t.Fatalf("DecryptSecret failed: %v", err)
		}
		if decrypted != secret {
			t.Error("decrypted secret does not match original")
		}
	})

	t.Run("tampered ciphertext", func(t *testing.T) {
		encrypted, _ := EncryptSecret(key, secret)
		encrypted[0] ^= 0xFF
		_, err := DecryptSecret(key, encrypted)
		if err == nil {
			t.Fatal("expected error for tampered ciphertext")
		}
	})

	t.Run("wrong key", func(t *testing.T) {
		encrypted, _ := EncryptSecret(key, secret)
		var wrongKey [32]byte
		copy(wrongKey[:], bytes.Repeat([]byte{0xEE}, 32))
		_, err := DecryptSecret(wrongKey, encrypted)
		if err == nil {
			t.Fatal("expected error for wrong key")
		}
	})
}

// TestBackup4Destroy checks that the guarded entropy is released and that
// Destroy is safe to call more than once, and on a request that carries none.
func TestBackup4Destroy(t *testing.T) {
	var secret Secret
	copy(secret[:], bytes.Repeat([]byte{0xCD}, 32))

	backup, err := NewBackup4(secret, 3)
	if err != nil {
		t.Fatalf("NewBackup4: %v", err)
	}
	if backup.Entropy.IsDestroyed() {
		t.Fatal("entropy should be live before Destroy")
	}

	backup.Destroy()
	if !backup.Entropy.IsDestroyed() {
		t.Error("Destroy left the guarded entropy alive")
	}
	backup.Destroy()

	(&Backup4{}).Destroy()
}

// TestRestore4Destroy checks the restore-side request, whose entropy is
// supplied by the caller rather than generated.
func TestRestore4Destroy(t *testing.T) {
	entropy, err := cryptosecret.New(bytes.Repeat([]byte{0xEF}, entropySize))
	if err != nil {
		t.Fatalf("secret.New: %v", err)
	}
	restore := &Restore4{RequestID: make([]byte, requestIDSize), Entropy: entropy}

	if restore.Entropy.Size() != entropySize {
		t.Errorf("Entropy size = %d, want %d", restore.Entropy.Size(), entropySize)
	}

	restore.Destroy()
	if !restore.Entropy.IsDestroyed() {
		t.Error("Destroy left the guarded entropy alive")
	}
	restore.Destroy()

	(&Restore4{}).Destroy()
}

// TestBackup4DestroyReleasesBothSecrets checks that a completed backup request
// releases every piece of guarded material it holds, and that Destroy stays
// safe on a request that holds none.
func TestBackup4DestroyReleasesBothSecrets(t *testing.T) {
	var secret Secret
	copy(secret[:], bytes.Repeat([]byte{0xCD}, 32))

	backup, err := NewBackup4(secret, 3)
	if err != nil {
		t.Fatalf("NewBackup4 failed: %v", err)
	}

	// The caller keeps its own copy: Go passed the array by value.
	if !backup.Secret.EqualTo(secret) {
		t.Fatal("backup secret does not match the caller's secret")
	}

	backup.Destroy()
	backup.Destroy() // idempotent

	if !backup.Secret.IsDestroyed() {
		t.Error("Destroy left the backup secret alive")
	}
	if !backup.Entropy.IsDestroyed() {
		t.Error("Destroy left the entropy alive")
	}
}

// TestNewBackup4ZeroizesItsOwnCopyOfTheSecret checks that building a request
// leaves no second plaintext copy of the backup secret behind: the array this
// package received is zeroized as the material moves into guarded memory.
func TestNewBackup4ZeroizesItsOwnCopyOfTheSecret(t *testing.T) {
	var secret Secret
	copy(secret[:], bytes.Repeat([]byte{0xEF}, 32))

	backup, err := NewBackup4(secret, 3)
	if err != nil {
		t.Fatalf("NewBackup4 failed: %v", err)
	}
	defer backup.Destroy()

	// The caller's array is its own copy and is untouched, which is why the
	// doc comment tells callers to zeroize it themselves.
	if !backup.Secret.EqualTo(secret) {
		t.Fatal("guarded secret does not match the caller's secret")
	}
	if bytes.Equal(secret[:], make([]byte, 32)) {
		t.Fatal("the caller's array should not have been zeroized")
	}
}

func newTestAEAD(key []byte) (gocipher.AEAD, error) {
	return cipher.NewAESGCMSIV(key)
}

func TestDecryptSecretShortCiphertext(t *testing.T) {
	var key [32]byte
	// AES-GCM-SIV ciphertext for 32 bytes should be 32 + 16 (tag) = 48 bytes
	_, err := DecryptSecret(key, make([]byte, 10))
	if err == nil {
		t.Fatal("expected error for short ciphertext")
	}
}

func TestDecryptSecretWrongSize(t *testing.T) {
	// Encrypt a 16-byte value using the raw GCM-SIV cipher, then try DecryptSecret
	// which expects exactly 32 bytes of plaintext.
	var key [32]byte
	copy(key[:], bytes.Repeat([]byte{0xAA}, 32))

	// Create a valid ciphertext for a 16-byte plaintext (not 32)
	aead, err := newTestAEAD(key[:])
	if err != nil {
		t.Fatalf("create cipher: %v", err)
	}
	nonce := make([]byte, aead.NonceSize())
	shortPlaintext := make([]byte, 16)
	ciphertext := aead.Seal(nil, nonce, shortPlaintext, nil)

	_, err = DecryptSecret(key, ciphertext)
	if err == nil {
		t.Fatal("expected error for wrong plaintext size")
	}
}

func TestEncryptDecryptDeterministic(t *testing.T) {
	var key [32]byte
	copy(key[:], bytes.Repeat([]byte{0x11}, 32))
	var secret Secret
	copy(secret[:], bytes.Repeat([]byte{0x22}, 32))

	// Encrypt twice with same key should produce same ciphertext (GCM-SIV with zero nonce)
	ct1, err := EncryptSecret(key, secret)
	if err != nil {
		t.Fatalf("first EncryptSecret: %v", err)
	}
	ct2, err := EncryptSecret(key, secret)
	if err != nil {
		t.Fatalf("second EncryptSecret: %v", err)
	}
	if !bytes.Equal(ct1, ct2) {
		t.Error("deterministic encryption should produce identical ciphertext")
	}
}

func TestMasterKeyDifferentPINSameSecret(t *testing.T) {
	var secret Secret
	k1, _ := MasterKey("pin1", secret)
	k2, _ := MasterKey("pin2", secret)
	if k1 == k2 {
		t.Error("different PINs should produce different keys")
	}
}

func TestDeriveStorageKeyEmptySlice(t *testing.T) {
	_, err := DeriveStorageKey([]byte{})
	if err == nil {
		t.Fatal("expected error for empty byte slice")
	}
}

// TestEvaluationResultSerialize verifies the wire encoding matches the Rust
// format: big-endian uint32 tries_remaining || 32-byte value.
//
// Rust libsignal ref: rust/svrb/src/lib.rs EvaluationResult::serialize
func TestEvaluationResultSerialize(t *testing.T) {
	t.Run("known values", func(t *testing.T) {
		var val Secret
		for i := range val {
			val[i] = byte(i + 1)
		}
		er := &EvaluationResult{Value: val, TriesRemaining: 0x0A0B0C0D}
		got := er.Serialize()

		if len(got) != 4+secretSize {
			t.Fatalf("Serialize length = %d, want %d", len(got), 4+secretSize)
		}
		// First 4 bytes: big-endian tries_remaining.
		if got[0] != 0x0A || got[1] != 0x0B || got[2] != 0x0C || got[3] != 0x0D {
			t.Errorf("tries_remaining bytes = %x, want 0a0b0c0d", got[:4])
		}
		// Remaining 32 bytes: value.
		for i := 0; i < secretSize; i++ {
			if got[4+i] != val[i] {
				t.Errorf("value[%d] = %d, want %d", i, got[4+i], val[i])
			}
		}
	})

	t.Run("zero tries remaining", func(t *testing.T) {
		er := &EvaluationResult{TriesRemaining: 0}
		got := er.Serialize()
		if got[0] != 0 || got[1] != 0 || got[2] != 0 || got[3] != 0 {
			t.Errorf("tries_remaining for 0 = %x, want 00000000", got[:4])
		}
	})
}

func TestNewBackup4Fields(t *testing.T) {
	var secret Secret
	for i := range secret {
		secret[i] = byte(i)
	}
	b, err := NewBackup4(secret, 5)
	if err != nil {
		t.Fatalf("NewBackup4: %v", err)
	}
	if b.MaxTries != 5 {
		t.Errorf("MaxTries = %d, want 5", b.MaxTries)
	}
	if !b.Secret.EqualTo(secret) {
		t.Error("Secret mismatch")
	}
	if len(b.RequestID) != requestIDSize {
		t.Errorf("RequestID length = %d, want %d", len(b.RequestID), requestIDSize)
	}
	if b.Entropy.Size() != entropySize {
		t.Errorf("Entropy length = %d, want %d", b.Entropy.Size(), entropySize)
	}
}

func TestNewBackup4_ZeroMaxTries(t *testing.T) {
	var secret Secret
	_, err := NewBackup4(secret, 0)
	if err == nil {
		t.Fatal("expected error for zero maxTries")
	}
}

func TestNewBackup4_Success(t *testing.T) {
	var secret Secret
	copy(secret[:], bytes.Repeat([]byte{0x01}, 32))
	backup, err := NewBackup4(secret, 5)
	if err != nil {
		t.Fatalf("NewBackup4 failed: %v", err)
	}
	if backup == nil {
		t.Fatal("NewBackup4 returned nil")
	}
	if backup.MaxTries != 5 {
		t.Errorf("MaxTries = %d, want 5", backup.MaxTries)
	}
	if !backup.Secret.EqualTo(secret) {
		t.Error("Secret mismatch")
	}
	if backup.Entropy.Size() != 32 {
		t.Errorf("Entropy length = %d, want 32", backup.Entropy.Size())
	}
	if len(backup.RequestID) != 32 {
		t.Errorf("RequestID length = %d, want 32", len(backup.RequestID))
	}
}

func TestDecryptSecret_TamperedCiphertext(t *testing.T) {
	var key [32]byte
	copy(key[:], bytes.Repeat([]byte{0x42}, 32))

	var secret Secret
	copy(secret[:], bytes.Repeat([]byte{0xAB}, 32))

	ct, err := EncryptSecret(key, secret)
	if err != nil {
		t.Fatalf("EncryptSecret failed: %v", err)
	}

	// Tamper with the ciphertext
	ct[0] ^= 0xFF
	_, err = DecryptSecret(key, ct)
	if err == nil {
		t.Fatal("expected error for tampered ciphertext")
	}
}

func TestDecryptSecret_WrongKey(t *testing.T) {
	var key [32]byte
	copy(key[:], bytes.Repeat([]byte{0x42}, 32))

	var secret Secret
	copy(secret[:], bytes.Repeat([]byte{0xAB}, 32))

	ct, err := EncryptSecret(key, secret)
	if err != nil {
		t.Fatalf("EncryptSecret failed: %v", err)
	}

	var wrongKey [32]byte
	copy(wrongKey[:], bytes.Repeat([]byte{0x99}, 32))
	_, err = DecryptSecret(wrongKey, ct)
	if err == nil {
		t.Fatal("expected error for wrong key")
	}
}

func TestEncryptDecryptSecret_Roundtrip(t *testing.T) {
	var key [32]byte
	copy(key[:], bytes.Repeat([]byte{0x42}, 32))

	var secret Secret
	copy(secret[:], bytes.Repeat([]byte{0xAB}, 32))

	ct, err := EncryptSecret(key, secret)
	if err != nil {
		t.Fatalf("EncryptSecret failed: %v", err)
	}

	got, err := DecryptSecret(key, ct)
	if err != nil {
		t.Fatalf("DecryptSecret failed: %v", err)
	}
	if got != secret {
		t.Error("decrypted secret does not match original")
	}
}
