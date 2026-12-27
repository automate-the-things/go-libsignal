// This file implements AES-CTR, used by sealed sender v1.
//
// The implementation uses a 32-bit big-endian counter matching
// Rust's ctr::Ctr32BE<Aes256>. The first 12 bytes of the 16-byte IV
// are a fixed nonce, and only the last 4 bytes are incremented as a
// big-endian 32-bit counter.

package cipher

import (
	"crypto/aes"
	goCipher "crypto/cipher"
	"encoding/binary"
	"math"
)

// AES256CTRNonceSize is the nonce size for AES-256-CTR-32-BE.
// Mirrors Rust signal_crypto::Aes256Ctr32::NONCE_SIZE = 12.
// Rust source: rust/crypto/src/aes_ctr.rs:16
const AES256CTRNonceSize = 12

// AES256CTR is a streaming AES-256-CTR cipher with a 12-byte nonce and
// 32-bit big-endian counter, mirroring Rust's signal_crypto::Aes256Ctr32.
// Rust source: rust/crypto/src/aes_ctr.rs:13-46
//
// The 32-bit counter limits the total keystream to
// (2^32 - initCtr) * 16 bytes from the starting counter position.
// Process returns ErrAESCTRInputTooLong if cumulative bytes across all
// calls would exceed this bound, preventing keystream reuse from counter
// wrap that would diverge from Rust's ctr::Ctr32BE semantics. Rust itself
// enforces no length cap and lets the counter wrap silently; the limit is a
// deliberate hardening measure beyond the Rust reference.
//
// Use NewAES256CTR to construct; call Process to encrypt or decrypt in-place.
type AES256CTR struct {
	stream    goCipher.Stream
	remaining int64 // bytes remaining before the 32-bit counter wraps
}

// NewAES256CTR constructs an AES-256-CTR-32-BE stream cipher matching
// Rust's Aes256Ctr32::from_key(key, nonce, init_ctr).
// Rust source: rust/crypto/src/aes_ctr.rs:35-45
//
// key must be exactly 32 bytes (AES-256).
// nonce must be exactly AES256CTRNonceSize (12) bytes.
// initCtr is the starting 32-bit big-endian counter value; seek is applied
// by constructing the IV as nonce(12 bytes) || be32(initCtr). The maximum
// total bytes processable is (math.MaxUint32 - initCtr + 1) * 16.
func NewAES256CTR(key, nonce []byte, initCtr uint32) (*AES256CTR, error) {
	if len(key) != 32 {
		return nil, &ErrInvalidKeyLength{Got: len(key), Expected: 32}
	}
	if len(nonce) != AES256CTRNonceSize {
		return nil, &ErrInvalidNonceLength{Got: len(nonce), Expected: AES256CTRNonceSize}
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// Build 16-byte IV: nonce(12) || be32(initCtr).
	var iv [aes.BlockSize]byte
	copy(iv[:AES256CTRNonceSize], nonce)
	binary.BigEndian.PutUint32(iv[AES256CTRNonceSize:], initCtr)

	// Compute remaining byte capacity: (MaxUint32 - initCtr + 1) blocks.
	remaining := (int64(math.MaxUint32) - int64(initCtr) + 1) * aes.BlockSize

	return &AES256CTR{stream: goCipher.NewCTR(block, iv[:]), remaining: remaining}, nil
}

// Process applies the AES-CTR keystream to buf in-place.
// Mirrors Rust Aes256Ctr32::process(&mut buf).
// Rust source: rust/crypto/src/aes_ctr.rs:43-45
//
// Returns ErrAESCTRInputTooLong if processing buf would cause the cumulative
// bytes across all Process calls to exceed (math.MaxUint32 - initCtr + 1) * 16,
// the point at which Go's underlying 128-bit counter would diverge from Rust's
// 32-bit ctr::Ctr32BE counter due to carry propagation.
func (c *AES256CTR) Process(buf []byte) error {
	if err := c.reserve(len(buf)); err != nil {
		return err
	}
	c.stream.XORKeyStream(buf, buf)
	return nil
}

// reserve takes n bytes from the remaining keystream capacity, or returns
// ErrAESCTRInputTooLong if fewer than n are left.
func (c *AES256CTR) reserve(n int) error {
	if int64(n) > c.remaining {
		return &ErrAESCTRInputTooLong{Length: int64(n), Max: c.remaining}
	}
	c.remaining -= int64(n)
	return nil
}

// AESCTREncrypt encrypts plaintext using AES-256-CTR with a zero IV
// and a 32-bit big-endian counter (matching Rust ctr::Ctr32BE).
// In CTR mode, encryption and decryption are identical XOR operations,
// so this function can also be used for decryption.
//
// The key must be 32 bytes (ErrAESCTRKeySize otherwise). Because the IV is
// fixed, a key must be used for one message only.
func AESCTREncrypt(key, plaintext []byte) ([]byte, error) {
	return aesCTR32BE(key, plaintext)
}

// AESCTRDecrypt decrypts ciphertext using AES-256-CTR with a zero IV
// and a 32-bit big-endian counter (matching Rust ctr::Ctr32BE).
// In CTR mode, decryption is the same operation as encryption. The key must
// be 32 bytes (ErrAESCTRKeySize otherwise).
func AESCTRDecrypt(key, ciphertext []byte) ([]byte, error) {
	return aesCTR32BE(key, ciphertext)
}

// aesCTR32BE performs AES-CTR encryption or decryption with a zero nonce and
// an initial counter of 0, as the sealed sender protocol requires.
func aesCTR32BE(key, input []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, &ErrAESCTRKeySize{}
	}

	var nonce [AES256CTRNonceSize]byte
	c, err := NewAES256CTR(key, nonce[:], 0)
	if err != nil {
		return nil, err
	}
	// Check the limit before allocating the output.
	if err := c.reserve(len(input)); err != nil {
		return nil, err
	}

	output := make([]byte, len(input))
	c.stream.XORKeyStream(output, input)
	return output, nil
}
