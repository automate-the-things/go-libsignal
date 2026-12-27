// Package cipher is a package for common encrypt/decrypt of symmetric key messages.
package cipher

import (
	"crypto/aes"

	"github.com/jeremyhahn/go-libsignal/pkg/internal/pkcs7"
)

// Decrypt decrypts AES-256-CBC ciphertext using the given iv and key, removing
// PKCS7 padding. The key must be exactly 32 bytes (AES-256). The ciphertext is
// not mutated.
//
// This function is used by the Signal session and group ciphers. The argument
// order (iv, key) differs from AESCBCDecrypt (key, iv); both delegate to the
// same underlying implementation.
//
// IMPORTANT: Callers MUST collapse all decrypt errors into a single opaque
// "decryption failed" result before returning to network peers. Returning
// distinct errors (e.g. bad padding vs. wrong key) creates an oracle that can
// be exploited for chosen-ciphertext attacks. This matches the Rust reference
// which maps all failures to DecryptionError::BadCiphertext("failed to decrypt").
// Rust source: rust/crypto/src/aes_cbc.rs:52
func Decrypt(iv, key, ciphertext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, &ErrCipherInvalidKeySize{Got: len(key)}
	}
	if len(ciphertext) < aes.BlockSize {
		return nil, ErrCiphertextTooShort
	}
	return AESCBCDecrypt(key, iv, ciphertext)
}

// Encrypt encrypts plaintext using AES-256-CBC with the given iv and key,
// appending PKCS7 padding. The key must be exactly 32 bytes (AES-256).
//
// The argument order (iv, key) differs from AESCBCEncrypt (key, iv); both
// delegate to the same underlying implementation.
func Encrypt(iv, key, plaintext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, &ErrCipherInvalidKeySize{Got: len(key)}
	}
	return AESCBCEncrypt(key, iv, plaintext)
}

// pkcs7Pad pads b with this package's error types; see pkcs7.Pad.
func pkcs7Pad(b []byte, blocksize int) ([]byte, error) {
	if blocksize <= 0 {
		return nil, &ErrCipherInvalidBlockSize{Got: blocksize}
	}
	return pkcs7.Pad(b, blocksize), nil
}

// pkcs7Unpad removes padding in constant time with this package's error types;
// see pkcs7.Unpad.
func pkcs7Unpad(b []byte, blocksize int) ([]byte, error) {
	if blocksize <= 0 {
		return nil, &ErrCipherInvalidBlockSize{Got: blocksize}
	}
	if len(b) == 0 {
		return nil, ErrInvalidPKCS7Data
	}
	unpadded, ok := pkcs7.Unpad(b, blocksize)
	if !ok {
		return nil, ErrInvalidPKCS7Padding
	}
	return unpadded, nil
}
