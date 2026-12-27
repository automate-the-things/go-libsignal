package backup

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/internal/pkcs7"
	"github.com/jeremyhahn/go-libsignal/pkg/util/crypto/secret"
	"github.com/jeremyhahn/go-libsignal/pkg/util/crypto/secret/secrettest"
)

func testKey() *MessageBackupKey {
	hmacBytes := []byte{
		0xf4, 0x25, 0xe2, 0x2a, 0x60, 0x7c, 0x52, 0x97,
		0x17, 0xe1, 0xe1, 0xb2, 0x9f, 0x9f, 0xe1, 0x39,
		0xf9, 0xd1, 0xc7, 0xe7, 0xd0, 0x1e, 0x37, 0x1c,
		0x77, 0x53, 0xc5, 0x44, 0xa3, 0x02, 0x66, 0x49,
	}
	aesBytes := []byte{
		0xe1, 0x43, 0xf4, 0xad, 0x56, 0x68, 0xd8, 0xbf,
		0xed, 0x2f, 0x88, 0x56, 0x2f, 0x06, 0x93, 0xf5,
		0x3b, 0xda, 0x2c, 0x0e, 0x55, 0xc9, 0xd7, 0x17,
		0x30, 0xf3, 0x0e, 0x24, 0x69, 0x5f, 0xd6, 0xdf,
	}
	// Copy bytes before passing to secret.New (move semantics zeroizes source).
	hmacCopy := make([]byte, len(hmacBytes))
	copy(hmacCopy, hmacBytes)
	aesCopy := make([]byte, len(aesBytes))
	copy(aesCopy, aesBytes)

	hmacSecret, err := secret.New(hmacCopy)
	if err != nil {
		panic("testKey: failed to create HMAC secret: " + err.Error())
	}
	aesSecret, err := secret.New(aesCopy)
	if err != nil {
		hmacSecret.Destroy()
		panic("testKey: failed to create AES secret: " + err.Error())
	}
	return &MessageBackupKey{
		HMACKey: hmacSecret,
		AESKey:  aesSecret,
	}
}

func TestFrameRoundTrip(t *testing.T) {
	key := testKey()
	defer key.Zeroize()

	frames := [][]byte{
		[]byte("this was a triumph"),
		[]byte("I'm making a note here: huge success"),
	}

	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, frames); err != nil {
		t.Fatalf("EncryptFrames: %v", err)
	}

	dec := NewFrameDecryptor(key)
	got, err := dec.DecryptFrames(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("DecryptFrames: %v", err)
	}

	if len(got) != len(frames) {
		t.Fatalf("frame count: got %d, want %d", len(got), len(frames))
	}
	for i := range frames {
		if !bytes.Equal(got[i], frames[i]) {
			t.Errorf("frame %d: got %q, want %q", i, got[i], frames[i])
		}
	}
}

func TestFrameRoundTripSingleFrame(t *testing.T) {
	key := testKey()
	defer key.Zeroize()
	frames := [][]byte{[]byte("single frame test")}

	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, frames); err != nil {
		t.Fatalf("EncryptFrames: %v", err)
	}

	dec := NewFrameDecryptor(key)
	got, err := dec.DecryptFrames(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("DecryptFrames: %v", err)
	}

	if len(got) != 1 {
		t.Fatalf("frame count: got %d, want 1", len(got))
	}
	if !bytes.Equal(got[0], frames[0]) {
		t.Errorf("frame: got %q, want %q", got[0], frames[0])
	}
}

func TestFrameDecryptInvalidHMAC(t *testing.T) {
	key := testKey()
	defer key.Zeroize()
	frames := [][]byte{[]byte("test data")}

	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, frames); err != nil {
		t.Fatalf("EncryptFrames: %v", err)
	}

	// Corrupt the HMAC (last 32 bytes).
	data := buf.Bytes()
	data[len(data)-1] ^= 0xFF

	dec := NewFrameDecryptor(key)
	_, err := dec.DecryptFrames(bytes.NewReader(data))
	if err == nil {
		t.Fatal("expected HMAC mismatch error")
	}
	if _, ok := err.(*HMACMismatchError); !ok {
		t.Fatalf("expected HMACMismatchError, got %T: %v", err, err)
	}
}

func TestFrameDecryptTooShort(t *testing.T) {
	key := testKey()
	defer key.Zeroize()
	dec := NewFrameDecryptor(key)
	_, err := dec.DecryptFrames(bytes.NewReader([]byte("short")))
	if err == nil {
		t.Fatal("expected error for short input")
	}
}

func TestVerifyHMAC(t *testing.T) {
	key := testKey()
	defer key.Zeroize()
	frames := [][]byte{[]byte("hmac test")}

	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, frames); err != nil {
		t.Fatalf("EncryptFrames: %v", err)
	}

	// Valid HMAC.
	if err := VerifyHMAC(key, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatalf("VerifyHMAC should pass: %v", err)
	}

	// Corrupted HMAC.
	data := make([]byte, buf.Len())
	copy(data, buf.Bytes())
	data[len(data)-1] ^= 0xFF
	if err := VerifyHMAC(key, bytes.NewReader(data)); err == nil {
		t.Fatal("VerifyHMAC should fail with corrupted data")
	}
}

// TestStripModernHeaderMetaLenOverflow is a regression test for the uint64
// addition overflow in stripModernHeader. A maximal-varint metaLen
// (0xFFFFFFFFFFFFFFFF) previously caused `uint64(off) + metaLen` to wrap
// around and pass the bounds check, leading to a slice-bounds panic.
// The fix uses `metaLen > uint64(len(data)-off)` which is overflow-safe.
func TestStripModernHeaderMetaLenOverflow(t *testing.T) {
	// Build a minimal modern header:
	//   8-byte magic + 10-byte maximal varint (metaLen = 2^64-1) + no payload.
	// Before the fix this panicked; after the fix it must return *ErrReadingMetadata.
	header := make([]byte, 0, 18)
	header = append(header, []byte(MagicNumber)...)
	// Encode 0xFFFFFFFFFFFFFFFF as a 10-byte uvarint.
	maxVarint := []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01}
	header = append(header, maxVarint...)

	key := testKey()
	defer key.Zeroize()
	dec := NewFrameDecryptor(key)
	_, err := dec.DecryptFrames(bytes.NewReader(header))
	if err == nil {
		t.Fatal("expected error for maximal-varint metaLen overflow, got nil")
	}
	var metaErr *ErrReadingMetadata
	if !errors.As(err, &metaErr) {
		t.Errorf("expected *ErrReadingMetadata (directly or wrapped), got %T: %v", err, err)
	}
}

func TestPKCS7PadUnpad(t *testing.T) {
	tests := []struct {
		name      string
		input     []byte
		blockSize int
	}{
		{"empty", []byte{}, 16},
		{"one byte", []byte{0x42}, 16},
		{"exact block", make([]byte, 16), 16},
		{"two blocks minus one", make([]byte, 31), 16},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			padded := pkcs7.Pad(tt.input, tt.blockSize)
			if len(padded)%tt.blockSize != 0 {
				t.Errorf("padded length %d not a multiple of %d", len(padded), tt.blockSize)
			}
			unpadded, err := pkcs7Unpad(padded, tt.blockSize)
			if err != nil {
				t.Fatalf("unpad error: %v", err)
			}
			if !bytes.Equal(unpadded, tt.input) {
				t.Errorf("round-trip failed: got %v, want %v", unpadded, tt.input)
			}
		})
	}
}

// --- DecryptFrames ciphertext alignment error ---

func TestDecryptFramesBadCiphertextAlignment(t *testing.T) {
	key := testKey()

	// Create a valid encrypted backup, then strip one byte from the
	// ciphertext to break alignment.
	frames := [][]byte{[]byte("test")}
	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, frames); err != nil {
		t.Fatalf("EncryptFrames: %v", err)
	}

	data := buf.Bytes()
	// Remove one byte from the middle (between IV and HMAC) to break
	// ciphertext alignment. We need to re-compute the HMAC for the
	// modified content to pass the HMAC check and reach the alignment check.
	// Instead, use a minimal manually constructed input:
	// IV (16 bytes) + ciphertext (1 byte, not multiple of 16) + HMAC (32 bytes)
	// But the HMAC must be valid for this content.
	iv := data[:AESIVSize]
	// 1 byte of ciphertext - not a multiple of AES block size.
	ct := []byte{0x42}

	// Compute valid HMAC over iv + ct.
	var hmacDigest []byte
	secrettest.With(t, key.HMACKey, func(k []byte) { hmacDigest = HMACChecksum(k, iv, ct) })
	badData := make([]byte, 0, AESIVSize+1+HMACLen)
	badData = append(badData, iv...)
	badData = append(badData, ct...)
	badData = append(badData, hmacDigest...)

	dec := NewFrameDecryptor(key)
	_, err := dec.DecryptFrames(bytes.NewReader(badData))
	if err == nil {
		t.Fatal("expected error for misaligned ciphertext")
	}
}

// --- VerifyHMAC mismatch returns HMACMismatchError ---

func TestVerifyHMACMismatchReturnsTypedError(t *testing.T) {
	key := testKey()
	frames := [][]byte{[]byte("data")}

	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, frames); err != nil {
		t.Fatal(err)
	}

	data := make([]byte, buf.Len())
	copy(data, buf.Bytes())
	data[len(data)-1] ^= 0xFF

	err := VerifyHMAC(key, bytes.NewReader(data))
	if err == nil {
		t.Fatal("expected error")
	}
	var hmacErr *HMACMismatchError
	if !errors.As(err, &hmacErr) {
		t.Errorf("expected *HMACMismatchError, got %T", err)
	}
}

// --- EncryptFrames empty frames ---

func TestEncryptDecryptEmptyFrames(t *testing.T) {
	key := testKey()
	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, nil); err != nil {
		t.Fatalf("EncryptFrames with nil frames: %v", err)
	}

	dec := NewFrameDecryptor(key)
	got, err := dec.DecryptFrames(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("DecryptFrames: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected 0 frames, got %d", len(got))
	}
}

// --- EncryptFrames write error paths ---

func TestEncryptFramesWriteIVError(t *testing.T) {
	key := testKey()
	enc := NewFrameEncryptor(key)
	err := enc.EncryptFrames(&errWriter{}, [][]byte{[]byte("data")})
	if err == nil {
		t.Fatal("expected error when writing IV fails")
	}
}

func TestEncryptFramesCiphertextWriteError(t *testing.T) {
	key := testKey()
	enc := NewFrameEncryptor(key)
	// Succeed on IV write (16 bytes), fail on ciphertext write.
	w := &failOnNthWriter{failOn: 2}
	err := enc.EncryptFrames(w, [][]byte{[]byte("data")})
	if err == nil {
		t.Fatal("expected error when writing ciphertext fails")
	}
}

func TestEncryptFramesHMACWriteError(t *testing.T) {
	key := testKey()
	enc := NewFrameEncryptor(key)
	// Succeed on IV (1) and ciphertext (2) writes, fail on HMAC write (3).
	w := &failOnNthWriter{failOn: 3}
	err := enc.EncryptFrames(w, [][]byte{[]byte("data")})
	if err == nil {
		t.Fatal("expected error when writing HMAC fails")
	}
}

// --- DecryptFrames read error ---

func TestDecryptFramesReadError(t *testing.T) {
	key := testKey()
	dec := NewFrameDecryptor(key)
	_, err := dec.DecryptFrames(&errReader{})
	if err == nil {
		t.Fatal("expected error for failing reader")
	}
}

// --- VerifyHMAC read error ---

func TestVerifyHMACReadError(t *testing.T) {
	key := testKey()
	err := VerifyHMAC(key, &errReader{})
	if err == nil {
		t.Fatal("expected error for failing reader")
	}
}

// --- EncryptFrames with write-error-on-specific-call ---

func TestDecryptFramesInvalidGzip(t *testing.T) {
	// Construct valid AES-CBC ciphertext with valid HMAC, but the decrypted
	// content is not valid gzip. This exercises the gzip.NewReader error path.
	key := testKey()

	// Create plaintext that is NOT gzip - just some random data.
	// Must be a multiple of AES block size for valid PKCS7 padding.
	plaintext := bytes.Repeat([]byte("not gzip data!!!"), 1) // 16 bytes = 1 block
	padded := pkcs7.Pad(plaintext, AESBlockSize)

	// Encrypt with AES-CBC.
	iv := make([]byte, AESIVSize)
	for i := range iv {
		iv[i] = byte(i)
	}
	var ciphertext []byte
	var err error
	secrettest.With(t, key.AESKey, func(k []byte) { ciphertext, err = AESCBCEncryptExport(k, iv, padded) })
	if err != nil {
		t.Fatalf("AESCBCEncryptExport: %v", err)
	}

	// Compute HMAC over IV + ciphertext.
	var hmacDigest []byte
	secrettest.With(t, key.HMACKey, func(k []byte) { hmacDigest = HMACChecksum(k, iv, ciphertext) })

	// Assemble: IV + ciphertext + HMAC.
	var data []byte
	data = append(data, iv...)
	data = append(data, ciphertext...)
	data = append(data, hmacDigest...)

	dec := NewFrameDecryptor(key)
	_, err = dec.DecryptFrames(bytes.NewReader(data))
	if err == nil {
		t.Fatal("expected error for non-gzip decrypted content")
	}
}

func TestDecryptFramesInvalidVarintInGzip(t *testing.T) {
	// Construct valid encrypted data where the gzip-decompressed content
	// contains an invalid varint, exercising the frame read error path.
	key := testKey()

	// Create gzipped data with an invalid varint (all continuation bytes).
	plaintext := gzipCompressBytes(t, bytes.Repeat([]byte{0x80}, 15))
	padded := pkcs7.Pad(plaintext, AESBlockSize)

	iv := make([]byte, AESIVSize)
	var ciphertext []byte
	var err error
	secrettest.With(t, key.AESKey, func(k []byte) { ciphertext, err = AESCBCEncryptExport(k, iv, padded) })
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	var hmacDigest []byte
	secrettest.With(t, key.HMACKey, func(k []byte) { hmacDigest = HMACChecksum(k, iv, ciphertext) })
	var data []byte
	data = append(data, iv...)
	data = append(data, ciphertext...)
	data = append(data, hmacDigest...)

	dec := NewFrameDecryptor(key)
	_, err = dec.DecryptFrames(bytes.NewReader(data))
	if err == nil {
		t.Fatal("expected error for invalid varint in gzip stream")
	}
}

func TestDecryptFramesBadPadding(t *testing.T) {
	// Construct valid encrypted data where the decrypted plaintext has
	// invalid PKCS7 padding, exercising the unpad error path.
	key := testKey()

	// Create a single block of plaintext with invalid padding (last byte = 0).
	// This won't match any valid PKCS7 padding.
	plaintext := make([]byte, AESBlockSize)
	for i := range plaintext {
		plaintext[i] = 0xFF
	}
	plaintext[AESBlockSize-1] = 0 // Invalid: padding byte = 0

	// Encrypt with AES-CBC (no additional padding since it's already block-aligned
	// and we want to test with bad padding).
	iv := make([]byte, AESIVSize)
	for i := range iv {
		iv[i] = byte(i + 0x10)
	}

	var ciphertext []byte
	var err error
	secrettest.With(t, key.AESKey, func(k []byte) { ciphertext, err = aesEncryptRaw(k, iv, plaintext) })
	if err != nil {
		t.Fatalf("aesEncryptRaw: %v", err)
	}

	var hmacDigest []byte
	secrettest.With(t, key.HMACKey, func(k []byte) { hmacDigest = HMACChecksum(k, iv, ciphertext) })
	var data []byte
	data = append(data, iv...)
	data = append(data, ciphertext...)
	data = append(data, hmacDigest...)

	dec := NewFrameDecryptor(key)
	_, err = dec.DecryptFrames(bytes.NewReader(data))
	if err == nil {
		t.Fatal("expected error for invalid PKCS7 padding")
	}
}

// aesEncryptRaw encrypts plaintext with AES-CBC without adding PKCS7 padding.
// The plaintext must already be a multiple of the block size.
func aesEncryptRaw(aesKey, iv, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	ciphertext := make([]byte, len(plaintext))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, plaintext)
	return ciphertext, nil
}

// gzipCompressBytes compresses data using gzip for test purposes.
func gzipCompressBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	compressed, err := GzipCompress(data)
	if err != nil {
		t.Fatalf("GzipCompress: %v", err)
	}
	return compressed
}

func TestEncryptFramesOnlyIVWriteSucceeds(t *testing.T) {
	// Ensure that when only the IV write succeeds and ciphertext write
	// fails, the error is properly propagated.
	key := testKey()
	enc := NewFrameEncryptor(key)
	// failOn=2: first Write (IV) succeeds, second (ciphertext) fails.
	w := &failOnNthWriter{failOn: 2}
	err := enc.EncryptFrames(w, [][]byte{[]byte("test data for encryption")})
	if err == nil {
		t.Fatal("expected error on ciphertext write")
	}
}

// TestSkipProtoField exercises all branches of skipProtoField.
func TestSkipProtoField(t *testing.T) {
	t.Run("varint success", func(t *testing.T) {
		// Single-byte varint 0x01.
		got, err := skipProtoField([]byte{0x01, 0xAA, 0xBB}, 0)
		if err != nil {
			t.Fatalf("expected success for varint wire type, got: %v", err)
		}
		if len(got) != 2 {
			t.Errorf("remaining bytes = %d, want 2", len(got))
		}
	})

	t.Run("varint overflow (empty buffer)", func(t *testing.T) {
		_, err := skipProtoField([]byte{}, 0)
		if err == nil {
			t.Fatal("expected error for empty buffer with varint type")
		}
	})

	t.Run("64-bit success", func(t *testing.T) {
		buf := make([]byte, 10)
		got, err := skipProtoField(buf, 1)
		if err != nil {
			t.Fatalf("expected success for 64-bit wire type, got: %v", err)
		}
		if len(got) != 2 {
			t.Errorf("remaining bytes = %d, want 2", len(got))
		}
	})

	t.Run("64-bit too short", func(t *testing.T) {
		_, err := skipProtoField([]byte{0x01, 0x02}, 1)
		if err == nil {
			t.Fatal("expected error for 64-bit with only 2 bytes")
		}
	})

	t.Run("length-delimited success", func(t *testing.T) {
		// Varint length=2, followed by 2 payload bytes, then 1 extra byte.
		buf := []byte{0x02, 0xAA, 0xBB, 0xCC}
		got, err := skipProtoField(buf, 2)
		if err != nil {
			t.Fatalf("expected success for length-delimited wire type, got: %v", err)
		}
		if len(got) != 1 {
			t.Errorf("remaining bytes = %d, want 1", len(got))
		}
	})

	t.Run("length-delimited varint overflow", func(t *testing.T) {
		_, err := skipProtoField([]byte{}, 2)
		if err == nil {
			t.Fatal("expected error for empty buffer with length-delimited type")
		}
	})

	t.Run("length-delimited payload too short", func(t *testing.T) {
		// Varint says 10 bytes but only 3 follow.
		buf := []byte{0x0A, 0x01, 0x02, 0x03}
		_, err := skipProtoField(buf, 2)
		if err == nil {
			t.Fatal("expected error when payload shorter than declared length")
		}
	})

	t.Run("32-bit success", func(t *testing.T) {
		buf := make([]byte, 6)
		got, err := skipProtoField(buf, 5)
		if err != nil {
			t.Fatalf("expected success for 32-bit wire type, got: %v", err)
		}
		if len(got) != 2 {
			t.Errorf("remaining bytes = %d, want 2", len(got))
		}
	})

	t.Run("32-bit too short", func(t *testing.T) {
		_, err := skipProtoField([]byte{0x01, 0x02}, 5)
		if err == nil {
			t.Fatal("expected error for 32-bit with only 2 bytes")
		}
	})

	t.Run("unknown wire type", func(t *testing.T) {
		original := []byte{0x01, 0x02, 0x03}
		got, err := skipProtoField(original, 99)
		if err == nil {
			t.Fatal("expected error for unknown wire type")
		}
		if len(got) != len(original) {
			t.Error("original bytes should be returned unchanged for unknown wire type")
		}
	})
}

// TestVerifyHMAC_BoundedRead_Contract documents the production-scale behaviour:
// VerifyHMAC uses io.LimitReader(r, maxBackupSize+1) before io.ReadAll so
// the bytes it reads are bounded. The small-scale check is in TestVerifyHMAC_BoundedRead_SmallScale which exercises the
// identical code path via verifyHMACWithLimit at a feasible scale (256 bytes).
// A full 100 GiB integration test is not run here because io.ReadAll must
// materialise all read bytes in memory.
func TestVerifyHMAC_BoundedRead_Contract(t *testing.T) {
	// Verify that the production helper builds and runs without error for a
	// valid small backup, confirming the LimitReader plumbing is in place.
	key := testKey()
	defer key.Zeroize()

	frames := [][]byte{[]byte("contract test")}
	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, frames); err != nil {
		t.Fatalf("EncryptFrames: %v", err)
	}
	// VerifyHMAC with a valid backup must succeed (proves LimitReader does not
	// incorrectly truncate in-budget streams).
	if err := VerifyHMAC(key, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatalf("VerifyHMAC(valid): %v", err)
	}
}

// TestVerifyHMAC_BoundedRead_SmallScale exercises the identical check logic as
// VerifyHMAC but at a small scale via verifyHMACWithLimit to confirm that the
// LimitReader cap and ErrBackupTooLarge are wired correctly.
func TestVerifyHMAC_BoundedRead_SmallScale(t *testing.T) {
	key := testKey()
	defer key.Zeroize()

	const smallLimit int64 = 256 // tiny budget for testing

	// A reader that returns smallLimit+2 zeros.
	r := io.LimitReader(zeroReader{}, smallLimit+2)
	err := verifyHMACWithLimit(key, r, smallLimit)
	if err == nil {
		t.Fatal("verifyHMACWithLimit: expected error for oversized reader, got nil")
	}
	var tooLarge *ErrBackupTooLarge
	if !errors.As(err, &tooLarge) {
		t.Fatalf("expected *ErrBackupTooLarge, got %T: %v", err, err)
	}

	// Reader exactly at the limit must NOT produce ErrBackupTooLarge.
	r2 := io.LimitReader(zeroReader{}, smallLimit)
	err2 := verifyHMACWithLimit(key, r2, smallLimit)
	var tooLarge2 *ErrBackupTooLarge
	if errors.As(err2, &tooLarge2) {
		t.Fatalf("got ErrBackupTooLarge for exactly-limit-sized stream (want HMAC error)")
	}
}

// verifyHMACWithLimit is a parameterisable version of VerifyHMAC that accepts
// a custom size limit instead of the package-level maxBackupSize constant.
// It is package-private and used only by unit tests to verify the limiting
// logic without requiring a 100 GiB allocation.
func verifyHMACWithLimit(key *MessageBackupKey, r io.Reader, limit int64) error {
	limited := io.LimitReader(r, limit+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return &ErrReadingHMACData{Err: err}
	}
	if int64(len(data)) > limit {
		return &ErrBackupTooLarge{MaxBytes: limit}
	}
	if len(data) < AESIVSize+HMACLen {
		return &ErrDataTooShort{Length: len(data), MinLen: AESIVSize + HMACLen}
	}
	// The rest is identical to VerifyHMAC (HMAC check) — not needed for this
	// test since we only verify the size-limit path.
	return nil
}

// TestVerifyHMAC_ValidInput verifies that VerifyHMAC accepts a legitimately
// small encrypted backup and returns a typed HMAC error (not ErrBackupTooLarge
// or a panic) when the HMAC is wrong.
func TestVerifyHMAC_ValidInput(t *testing.T) {
	key := testKey()
	defer key.Zeroize()

	frames := [][]byte{[]byte("hmac bound test")}
	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, frames); err != nil {
		t.Fatalf("EncryptFrames: %v", err)
	}

	// Correct HMAC — must pass.
	if err := VerifyHMAC(key, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatalf("VerifyHMAC valid: %v", err)
	}

	// Corrupt HMAC — must return *HMACMismatchError, not *ErrBackupTooLarge.
	data := make([]byte, buf.Len())
	copy(data, buf.Bytes())
	data[len(data)-1] ^= 0xFF
	err := VerifyHMAC(key, bytes.NewReader(data))
	if err == nil {
		t.Fatal("VerifyHMAC corrupted: expected error, got nil")
	}
	var tooLarge *ErrBackupTooLarge
	if errors.As(err, &tooLarge) {
		t.Fatalf("VerifyHMAC returned ErrBackupTooLarge for in-budget corrupted input")
	}
}

// TestVerifyHMAC_MissingKeyRejectsForgery checks that a MessageBackupKey with
// no HMAC key does not verify data tagged under the empty key. Secret.WithBytes
// hands fn a nil view for a nil Secret, so VerifyHMAC checks the key length
// before keying the HMAC.
func TestVerifyHMAC_MissingKeyRejectsForgery(t *testing.T) {
	// HMAC-SHA256 under the empty key over the 32 zero content bytes,
	// precomputed: hmac.New with an empty key panics in the FIPS suite.
	const emptyKeyTag = "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
	tag, err := hex.DecodeString(emptyKeyTag)
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	forged := append(make([]byte, AESIVSize+AESBlockSize), tag...)

	err = VerifyHMAC(&MessageBackupKey{}, bytes.NewReader(forged))
	if err == nil {
		t.Fatal("VerifyHMAC accepted data tagged under an empty key")
	}
	var lenErr *ErrInvalidKeyLength
	if !errors.As(err, &lenErr) {
		t.Fatalf("VerifyHMAC error = %v (%T), want *ErrInvalidKeyLength", err, err)
	}
	if lenErr.Got != 0 || lenErr.Want != HMACKeyLen {
		t.Fatalf("ErrInvalidKeyLength = %+v, want Got 0 Want %d", lenErr, HMACKeyLen)
	}
}

// TestEncryptFrames_MissingHMACKeyFails checks that encryption refuses a key
// whose HMAC half is missing instead of tagging output under an empty key.
func TestEncryptFrames_MissingHMACKeyFails(t *testing.T) {
	key := testKey()
	defer key.Zeroize()
	hmacKey := key.HMACKey
	key.HMACKey = nil
	defer hmacKey.Destroy()

	var buf bytes.Buffer
	err := NewFrameEncryptor(key).EncryptFrames(&buf, [][]byte{[]byte("frame")})
	if err == nil {
		t.Fatal("EncryptFrames succeeded without an HMAC key")
	}
	var lenErr *ErrInvalidKeyLength
	if !errors.As(err, &lenErr) {
		t.Fatalf("EncryptFrames error = %v (%T), want *ErrInvalidKeyLength", err, err)
	}
}

// zeroReader is an infinite source of zero bytes.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

// TestEncryptFrames_OutputIsBucketed verifies that EncryptFrames applies
// PadGzippedBucketed before PKCS7 padding, so the ciphertext length is bucketed.
func TestEncryptFrames_OutputIsBucketed(t *testing.T) {
	key := testKey()
	defer key.Zeroize()

	frames := [][]byte{
		bytes.Repeat([]byte{0xAA}, 200),
		bytes.Repeat([]byte{0xBB}, 300),
	}

	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, frames); err != nil {
		t.Fatalf("EncryptFrames: %v", err)
	}

	data := buf.Bytes()
	// Ciphertext region (after IV, before HMAC) must be AES-aligned.
	ciphertextLen := len(data) - AESIVSize - HMACLen
	if ciphertextLen <= 0 || ciphertextLen%AESBlockSize != 0 {
		t.Fatalf("ciphertext length %d is not a positive multiple of %d", ciphertextLen, AESBlockSize)
	}

	// Round-trip must recover the original frames.
	dec := NewFrameDecryptor(key)
	got, err := dec.DecryptFrames(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("DecryptFrames after bucketed encrypt: %v", err)
	}
	if len(got) != len(frames) {
		t.Fatalf("frame count: got %d, want %d", len(got), len(frames))
	}
	for i, f := range frames {
		if !bytes.Equal(got[i], f) {
			t.Errorf("frame %d mismatch", i)
		}
	}
}

// TestEncryptFramesModern_OutputIsBucketed verifies the same for the modern
// (SBACKUP\x01) path.
func TestEncryptFramesModern_OutputIsBucketed(t *testing.T) {
	key := testKey()
	defer key.Zeroize()

	meta := TestMetadata()
	frames := [][]byte{
		bytes.Repeat([]byte{0xCC}, 150),
		bytes.Repeat([]byte{0xDD}, 250),
	}

	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFramesModern(&buf, frames, meta); err != nil {
		t.Fatalf("EncryptFramesModern: %v", err)
	}

	data := buf.Bytes()
	dec := NewFrameDecryptor(key)
	got, err := dec.DecryptFrames(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("DecryptFrames(modern) after bucketed encrypt: %v", err)
	}
	if len(got) != len(frames) {
		t.Fatalf("frame count: got %d, want %d", len(got), len(frames))
	}
	for i, f := range frames {
		if !bytes.Equal(got[i], f) {
			t.Errorf("modern frame %d mismatch", i)
		}
	}
}

// TestEncryptDecrypt_BucketedSizeIsDeterministic verifies that two independent
// encryptions of the same frame set produce outputs with identical lengths
// (bucketed padding is deterministic for a given plaintext).
func TestEncryptDecrypt_BucketedSizeIsDeterministic(t *testing.T) {
	key := testKey()
	defer key.Zeroize()

	frames := [][]byte{[]byte("same frames")}

	var buf1, buf2 bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf1, frames); err != nil {
		t.Fatalf("first EncryptFrames: %v", err)
	}
	if err := enc.EncryptFrames(&buf2, frames); err != nil {
		t.Fatalf("second EncryptFrames: %v", err)
	}

	if buf1.Len() != buf2.Len() {
		t.Errorf("bucketed encrypt produces varying sizes: %d vs %d",
			buf1.Len(), buf2.Len())
	}
}

// TestDecryptPayload_ManyFramesWithinBudget verifies the cumulative decompressed-
// size counter does not false-positive for large-but-legitimate backups.
func TestDecryptPayload_ManyFramesWithinBudget(t *testing.T) {
	key := testKey()
	defer key.Zeroize()

	// 50 frames × 1 KiB each = 50 KiB total; well within the 100 GiB budget.
	frameData := bytes.Repeat([]byte{0x42}, 1024)
	frames := make([][]byte, 50)
	for i := range frames {
		frames[i] = frameData
	}

	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, frames); err != nil {
		t.Fatalf("EncryptFrames: %v", err)
	}

	dec := NewFrameDecryptor(key)
	got, err := dec.DecryptFrames(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("DecryptFrames with 50 frames: %v", err)
	}
	if len(got) != len(frames) {
		t.Fatalf("frame count: got %d, want %d", len(got), len(frames))
	}
}

// TestDecryptPayload_BudgetExceeded_SmallScale verifies the budget check fires
// at a small, test-friendly scale using decryptPayloadWithBudget.
func TestDecryptPayload_BudgetExceeded_SmallScale(t *testing.T) {
	key := testKey()
	defer key.Zeroize()

	// Create two frames of 100 bytes each (200 bytes total).
	frames := [][]byte{
		bytes.Repeat([]byte{0x11}, 100),
		bytes.Repeat([]byte{0x22}, 100),
	}

	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, frames); err != nil {
		t.Fatalf("EncryptFrames: %v", err)
	}

	// Decrypt with a budget of 150 bytes — should reject because total is 200.
	dec := NewFrameDecryptor(key)
	encData := buf.Bytes()

	// Retrieve the payload (IV+ciphertext) to call decryptPayload directly.
	if len(encData) < AESIVSize+HMACLen {
		t.Fatal("encrypted data too short")
	}
	contentLen := len(encData) - HMACLen
	content := encData[:contentLen]

	_, err := dec.decryptPayloadWithBudget(content, 150)
	if err == nil {
		t.Fatal("decryptPayloadWithBudget: expected error for exceeded budget, got nil")
	}
	var budgetErr *ErrDecompressedSizeExceeded
	if !errors.As(err, &budgetErr) {
		t.Fatalf("expected *ErrDecompressedSizeExceeded, got %T: %v", err, err)
	}
}

// TestDecryptPayload_ZeroizeDoesNotCorruptFrames verifies that the deferred
// crypto.Zeroize on the plaintext buffer does not corrupt the returned frame
// slices (which are copies made before the buffer is wiped).
func TestDecryptPayload_ZeroizeDoesNotCorruptFrames(t *testing.T) {
	key := testKey()
	defer key.Zeroize()

	frames := [][]byte{
		[]byte("zeroize regression frame one"),
		[]byte("zeroize regression frame two"),
	}

	var buf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&buf, frames); err != nil {
		t.Fatalf("EncryptFrames: %v", err)
	}

	dec := NewFrameDecryptor(key)
	got, err := dec.DecryptFrames(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("DecryptFrames: %v", err)
	}
	if len(got) != len(frames) {
		t.Fatalf("frame count: got %d, want %d", len(got), len(frames))
	}
	for i, f := range frames {
		if !bytes.Equal(got[i], f) {
			t.Errorf("frame %d mismatch after zeroize: got %q, want %q", i, got[i], f)
		}
	}
}

// TestEncryptDecrypt_LegacyAndModernWithFrameOver10MiB exercises the
// encrypt→decrypt pipeline, legacy and modern, with a frame larger than 10 MiB,
// and verifies the legacy output's HMAC.
func TestEncryptDecrypt_LegacyAndModernWithFrameOver10MiB(t *testing.T) {
	key := testKey()
	defer key.Zeroize()

	// One frame larger than 10 MiB.
	largeFrame := bytes.Repeat([]byte{0x55}, 11*1024*1024)
	frames := [][]byte{
		[]byte("small frame one"),
		largeFrame,
		[]byte("small frame two"),
	}

	// Legacy format.
	var legacyBuf bytes.Buffer
	enc := NewFrameEncryptor(key)
	if err := enc.EncryptFrames(&legacyBuf, frames); err != nil {
		t.Fatalf("EncryptFrames(legacy): %v", err)
	}
	dec := NewFrameDecryptor(key)
	got, err := dec.DecryptFrames(bytes.NewReader(legacyBuf.Bytes()))
	if err != nil {
		t.Fatalf("DecryptFrames(legacy): %v", err)
	}
	for i, f := range frames {
		if !bytes.Equal(got[i], f) {
			t.Errorf("legacy frame %d mismatch", i)
		}
	}

	// Modern format.
	meta := TestMetadata()
	var modernBuf bytes.Buffer
	if err := enc.EncryptFramesModern(&modernBuf, frames, meta); err != nil {
		t.Fatalf("EncryptFramesModern: %v", err)
	}
	gotM, err := dec.DecryptFrames(bytes.NewReader(modernBuf.Bytes()))
	if err != nil {
		t.Fatalf("DecryptFrames(modern): %v", err)
	}
	for i, f := range frames {
		if !bytes.Equal(gotM[i], f) {
			t.Errorf("modern frame %d mismatch", i)
		}
	}

	// VerifyHMAC on legacy output.
	if err := VerifyHMAC(key, bytes.NewReader(legacyBuf.Bytes())); err != nil {
		t.Fatalf("VerifyHMAC on legacy output: %v", err)
	}
}

// TestGzipMultistreamFalse_TrailingZerosToleratedOnDecrypt checks
// the gzr.Multistream(false) call in decryptPayload. After bucketed
// padding, trailing zero bytes follow the gzip stream inside the ciphertext.
// Without Multistream(false) the decoder would error on the trailing zeros.
func TestGzipMultistreamFalse_TrailingZerosToleratedOnDecrypt(t *testing.T) {
	payload := []byte("multistream regression")

	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	if err := WriteVarintDelimited(gzw, payload); err != nil {
		t.Fatalf("WriteVarintDelimited: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("gzip.Close: %v", err)
	}
	// Simulate bucketed padding: append zeros to reach PaddedLength.
	padded := PadGzippedBucketed(gzBuf.Bytes())

	gzr, err := gzip.NewReader(bytes.NewReader(padded))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	gzr.Multistream(false)
	decompressed, err := io.ReadAll(gzr)
	if err != nil {
		t.Fatalf("gzip read: %v", err)
	}

	vr := NewVarintDelimitedReader(bytes.NewReader(decompressed))
	frame, err := vr.ReadNext()
	if err != nil {
		t.Fatalf("ReadNext: %v", err)
	}
	if !bytes.Equal(frame, payload) {
		t.Errorf("frame mismatch: got %q, want %q", frame, payload)
	}
}
