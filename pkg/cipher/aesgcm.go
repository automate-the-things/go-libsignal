// Package cipher — AES-256-GCM (AEAD, one-shot and streaming).
//
// AESGCMEncrypt and AESGCMDecrypt mirror the semantics of Rust's
// signal_crypto::Aes256GcmEncryption / Aes256GcmDecryption for the
// one-shot (non-streaming) path.
//
// AES256GCMEncryption and AES256GCMDecryption provide the streaming
// equivalents matching Rust's incremental Update/ComputeTag/VerifyTag API.
// Rust source: rust/crypto/src/aes_gcm.rs

package cipher

import (
	"crypto/aes"
	goCipher "crypto/cipher"
	"slices"

	crypto "github.com/jeremyhahn/go-libsignal/pkg/util/crypto"
)

// AESGCMNonceSize is the nonce size for AES-256-GCM.
// Mirrors Rust signal_crypto::Aes256GcmEncryption::NONCE_SIZE = 12.
// Rust source: rust/crypto/src/aes_gcm.rs:16
const AESGCMNonceSize = 12

// AESGCMTagSize is the authentication tag size for AES-256-GCM.
// Mirrors Rust signal_crypto::Aes256GcmEncryption::TAG_SIZE = 16.
// Rust source: rust/crypto/src/aes_gcm.rs:15
const AESGCMTagSize = 16

// checkGCMSizes checks the AES-256 key and GCM nonce lengths.
func checkGCMSizes(key, nonce []byte) error {
	if len(key) != 32 {
		return &ErrInvalidKeyLength{Got: len(key), Expected: 32}
	}
	if len(nonce) != AESGCMNonceSize {
		return &ErrInvalidNonceLength{Got: len(nonce), Expected: AESGCMNonceSize}
	}
	return nil
}

// newGCM returns the AES-GCM AEAD for key.
func newGCM(key []byte) (goCipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return goCipher.NewGCM(block)
}

// gcmStream is the state shared by the streaming encryptor and decryptor:
// owned copies of the parameters and the data buffered so far.
type gcmStream struct {
	key   []byte
	nonce []byte
	aad   []byte
	buf   []byte
}

func newGCMStream(key, nonce, aad []byte) (gcmStream, error) {
	if err := checkGCMSizes(key, nonce); err != nil {
		return gcmStream{}, err
	}
	return gcmStream{
		key:   slices.Clone(key),
		nonce: slices.Clone(nonce),
		aad:   slices.Clone(aad),
	}, nil
}

// AESGCMEncrypt encrypts plaintext with AES-256-GCM using the given key,
// nonce, and additional authenticated data. Returns ciphertext || tag.
//
// key must be 32 bytes (AES-256).
// nonce must be AESGCMNonceSize (12) bytes.
func AESGCMEncrypt(key, nonce, plaintext, aad []byte) ([]byte, error) {
	if err := checkGCMSizes(key, nonce); err != nil {
		return nil, err
	}

	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

// AESGCMDecrypt decrypts AES-256-GCM ciphertext (with appended 16-byte tag)
// and verifies authentication. Returns the plaintext on success.
//
// key must be 32 bytes (AES-256).
// nonce must be AESGCMNonceSize (12) bytes.
// ciphertext must include the 16-byte authentication tag appended at the end.
func AESGCMDecrypt(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	if err := checkGCMSizes(key, nonce); err != nil {
		return nil, err
	}
	if len(ciphertext) < AESGCMTagSize {
		return nil, &ErrCipherCiphertextTooShort{}
	}

	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

// AES256GCMEncryption is a streaming AES-256-GCM encryptor. Encrypt buffers
// plaintext and ComputeTag seals it once at the end, because crypto/cipher
// does not expose incremental GHASH. The tag covers all data passed to
// Encrypt and the AAD supplied to NewAES256GCMEncryption.
//
// Mirrors Rust signal_crypto::Aes256GcmEncryption.
// Rust source: rust/crypto/src/aes_gcm.rs:133-152
//
// Usage:
//
//	enc, err := NewAES256GCMEncryption(key, nonce, aad)
//	enc.Encrypt(chunk1)
//	enc.Encrypt(chunk2)
//	ciphertext, tag, err := enc.ComputeTag()
type AES256GCMEncryption struct {
	gcmStream
}

// NewAES256GCMEncryption constructs a streaming AES-256-GCM encryptor.
//
// key must be 32 bytes (AES-256).
// nonce must be AESGCMNonceSize (12) bytes.
// aad is the additional authenticated data; it may be nil.
//
// Mirrors Rust Aes256GcmEncryption::new(key, nonce, aad).
// Rust source: rust/crypto/src/aes_gcm.rs:139-151
func NewAES256GCMEncryption(key, nonce, aad []byte) (*AES256GCMEncryption, error) {
	st, err := newGCMStream(key, nonce, aad)
	if err != nil {
		return nil, err
	}
	return &AES256GCMEncryption{st}, nil
}

// Encrypt encrypts buf in-place, appending the resulting ciphertext to the
// internal buffer. The caller should not read the result until ComputeTag.
//
// Mirrors Rust Aes256GcmEncryption::encrypt(&mut buf).
// Rust source: rust/crypto/src/aes_gcm.rs:142-148
func (e *AES256GCMEncryption) Encrypt(buf []byte) {
	e.buf = append(e.buf, buf...)
}

// ComputeTag finalises encryption, returning the 16-byte authentication tag.
// After this call the AES256GCMEncryption must not be reused.
//
// Returns the encrypted ciphertext (in-place in the internal buffer) and the
// 16-byte GCM authentication tag.
//
// Mirrors Rust Aes256GcmEncryption::compute_tag(self) -> [u8; TAG_SIZE].
// Rust source: rust/crypto/src/aes_gcm.rs:152
func (e *AES256GCMEncryption) ComputeTag() (ciphertext []byte, tag [AESGCMTagSize]byte, err error) {
	gcm, err := newGCM(e.key)
	if err != nil {
		return nil, tag, err
	}
	// Seal appends tag to ciphertext: output = ct || tag.
	// We extract ct and tag.
	sealed := gcm.Seal(nil, e.nonce, e.buf, e.aad)
	ctLen := len(sealed) - AESGCMTagSize
	ciphertext = sealed[:ctLen]
	copy(tag[:], sealed[ctLen:])
	return ciphertext, tag, nil
}

// AES256GCMDecryption is a streaming AES-256-GCM decryptor. Feed ciphertext
// chunks via Decrypt, then call VerifyTag to authenticate and obtain the
// plaintext. If the tag is invalid, VerifyTag returns ErrAESGCMAuthFailed and
// the
// buffered ciphertext is zeroed; no plaintext is returned.
//
// Mirrors Rust signal_crypto::Aes256GcmDecryption.
// Rust source: rust/crypto/src/aes_gcm.rs:163-191
//
// Usage:
//
//	dec, err := NewAES256GCMDecryption(key, nonce, aad)
//	dec.Decrypt(chunk1)
//	dec.Decrypt(chunk2)
//	plaintext, err := dec.VerifyTag(tag)
type AES256GCMDecryption struct {
	gcmStream
}

// NewAES256GCMDecryption constructs a streaming AES-256-GCM decryptor.
//
// key must be 32 bytes (AES-256).
// nonce must be AESGCMNonceSize (12) bytes.
// aad is the additional authenticated data; it may be nil.
//
// Mirrors Rust Aes256GcmDecryption::new(key, nonce, aad).
// Rust source: rust/crypto/src/aes_gcm.rs:165-176
func NewAES256GCMDecryption(key, nonce, aad []byte) (*AES256GCMDecryption, error) {
	st, err := newGCMStream(key, nonce, aad)
	if err != nil {
		return nil, err
	}
	return &AES256GCMDecryption{st}, nil
}

// Decrypt appends ciphertext to the internal buffer for later authentication.
//
// Mirrors Rust Aes256GcmDecryption::decrypt(&mut buf).
// Rust source: rust/crypto/src/aes_gcm.rs:178-184
func (d *AES256GCMDecryption) Decrypt(buf []byte) {
	d.buf = append(d.buf, buf...)
}

// VerifyTag authenticates all ciphertext fed via Decrypt against tag and,
// if successful, returns the decrypted plaintext. If authentication fails,
// the internal buffer is zeroed and ErrAESGCMAuthFailed is returned.
//
// tag must be exactly AESGCMTagSize (16) bytes.
//
// Mirrors Rust Aes256GcmDecryption::verify_tag(self, tag) -> Result<Vec<u8>>.
// Rust source: rust/crypto/src/aes_gcm.rs:186-191
func (d *AES256GCMDecryption) VerifyTag(tag []byte) ([]byte, error) {
	if len(tag) != AESGCMTagSize {
		return nil, &InvalidTagLengthError{Got: len(tag), Expected: AESGCMTagSize}
	}

	gcm, err := newGCM(d.key)
	if err != nil {
		crypto.Zeroize(d.buf)
		return nil, err
	}

	// Reconstruct the GCM wire format (ciphertext || tag) for Open.
	combined := slices.Concat(d.buf, tag)
	plaintext, err := gcm.Open(nil, d.nonce, combined, d.aad)
	if err != nil {
		// Zero out the internal buffer on authentication failure.
		crypto.Zeroize(d.buf)
		return nil, &ErrAESGCMAuthFailed{}
	}
	return plaintext, nil
}

// ErrAESGCMAuthFailed is returned by AES256GCMDecryption.VerifyTag when the
// authentication tag does not match the ciphertext.
type ErrAESGCMAuthFailed struct{}

func (e *ErrAESGCMAuthFailed) Error() string {
	return "aesgcm: authentication failed"
}
