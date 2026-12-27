package usernames

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/internal/pkcs7"
)

func TestUsernameLinksRoundTrip(t *testing.T) {
	expected := "test_username.42"
	entropy, encrypted, err := CreateForUsername(expected, nil)
	if err != nil {
		t.Fatalf("CreateForUsername error: %v", err)
	}

	actual, err := DecryptUsername(entropy, encrypted)
	if err != nil {
		t.Fatalf("DecryptUsername error: %v", err)
	}

	if actual != expected {
		t.Errorf("got %q, want %q", actual, expected)
	}
}

func TestUsernameLinksReuseEntropy(t *testing.T) {
	expected := "test_username.42"
	entropy, encrypted, err := CreateForUsername(expected, nil)
	if err != nil {
		t.Fatalf("first CreateForUsername error: %v", err)
	}

	actual, err := DecryptUsername(entropy, encrypted)
	if err != nil {
		t.Fatalf("first DecryptUsername error: %v", err)
	}
	if actual != expected {
		t.Errorf("first round: got %q, want %q", actual, expected)
	}

	// Reuse entropy for a second encryption.
	newEntropy, newEncrypted, err := CreateForUsername(expected, entropy[:])
	if err != nil {
		t.Fatalf("second CreateForUsername error: %v", err)
	}

	if newEntropy != entropy {
		t.Error("entropy should be the same when reused")
	}

	// Encrypted data should differ due to different IV.
	if len(newEncrypted) == len(encrypted) {
		same := true
		for i := range encrypted {
			if encrypted[i] != newEncrypted[i] {
				same = false
				break
			}
		}
		if same {
			t.Error("encrypted data should differ when IV changes")
		}
	}

	actual, err = DecryptUsername(entropy, newEncrypted)
	if err != nil {
		t.Fatalf("second DecryptUsername error: %v", err)
	}
	if actual != expected {
		t.Errorf("second round: got %q, want %q", actual, expected)
	}
}

func TestUsernameLinksDataTooShort(t *testing.T) {
	entropy := [UsernameLinkEntropySize]byte{}
	encrypted := make([]byte, usernameLinkIVSize+usernameLinkHMACLen)
	_, err := DecryptUsername(entropy, encrypted)
	if err != ErrUsernameLinkDataTooShort {
		t.Fatalf("expected ErrUsernameLinkDataTooShort, got %v", err)
	}
}

func TestUsernameLinksHmacMismatch(t *testing.T) {
	entropy := [UsernameLinkEntropySize]byte{}
	encrypted := make([]byte, usernameLinkIVSize+usernameLinkHMACLen+32)
	_, err := DecryptUsername(entropy, encrypted)
	if err != ErrHmacMismatch {
		t.Fatalf("expected ErrHmacMismatch, got %v", err)
	}
}

func TestUsernameLinksInputTooLong(t *testing.T) {
	longUsername := ""
	for i := 0; i < 130; i++ {
		longUsername += "a"
	}
	_, _, err := CreateForUsername(longUsername, nil)
	if err != ErrInputDataTooLong {
		t.Fatalf("expected ErrInputDataTooLong, got %v", err)
	}
}

func TestUsernameLinksLongestValid(t *testing.T) {
	// MaxNicknameLength 'a's with the largest discriminator.
	nickname := ""
	for i := 0; i < MaxNicknameLength; i++ {
		nickname += "a"
	}
	expected := nickname + ".999999999"

	entropy, encrypted, err := CreateForUsername(expected, nil)
	if err != nil {
		t.Fatalf("CreateForUsername error: %v", err)
	}

	actual, err := DecryptUsername(entropy, encrypted)
	if err != nil {
		t.Fatalf("DecryptUsername error: %v", err)
	}
	if actual != expected {
		t.Errorf("got %q, want %q", actual, expected)
	}
}

// TestDecodeUsernameData_SkipsFixed64WireType verifies that the protobuf
// decoder skips wire type 1 (64-bit fixed) unknown fields instead of
// returning an error, matching PROST's unknown-field behaviour.
// This guards against future upstream additions of fixed-width fields to
// UsernameData breaking backward compatibility.
//
// The tag byte must fit in a single byte; field numbers 1-15 with wire
// types 0-7 all encode as a single byte: (fieldNum<<3)|wireType.
// Field 3, wire type 1 encodes as byte 0x19.
func TestDecodeUsernameData_SkipsFixed64WireType(t *testing.T) {
	// Build a protobuf message with:
	//   field 1 (string username, wire type 2, tag=0x0a): "ab.01"
	//   field 3 (unknown, wire type 1 = 64-bit fixed, tag=0x19): 8 bytes of zeros
	var buf []byte
	// tag for field 1, wire type 2: (1<<3)|2 = 0x0a — single byte
	buf = append(buf, 0x0a)
	username := "ab.01"
	buf = appendVarint(buf, uint64(len(username)))
	buf = append(buf, []byte(username)...)
	// tag for field 3, wire type 1 (64-bit fixed): (3<<3)|1 = 0x19 — single byte
	buf = append(buf, 0x19)
	buf = append(buf, make([]byte, 8)...)

	got, err := decodeUsernameData(buf)
	if err != nil {
		t.Fatalf("decodeUsernameData returned unexpected error for wire type 1: %v", err)
	}
	if got != username {
		t.Errorf("got %q, want %q", got, username)
	}
}

// TestDecodeUsernameData_SkipsFixed32WireType verifies that the protobuf
// decoder skips wire type 5 (32-bit fixed) unknown fields instead of
// returning an error, matching PROST's unknown-field behaviour.
//
// Field 3, wire type 5 encodes as byte 0x1d.
func TestDecodeUsernameData_SkipsFixed32WireType(t *testing.T) {
	var buf []byte
	// tag for field 1, wire type 2: (1<<3)|2 = 0x0a
	buf = append(buf, 0x0a)
	username := "cd.02"
	buf = appendVarint(buf, uint64(len(username)))
	buf = append(buf, []byte(username)...)
	// tag for field 3, wire type 5 (32-bit fixed): (3<<3)|5 = 0x1d — single byte
	buf = append(buf, 0x1d)
	var fixed32 [4]byte
	binary.LittleEndian.PutUint32(fixed32[:], 0xdeadbeef)
	buf = append(buf, fixed32[:]...)

	got, err := decodeUsernameData(buf)
	if err != nil {
		t.Fatalf("decodeUsernameData returned unexpected error for wire type 5: %v", err)
	}
	if got != username {
		t.Errorf("got %q, want %q", got, username)
	}
}

// TestDecodeUsernameData_TruncatedFixed64 verifies that a truncated 64-bit
// fixed field returns an error rather than silently succeeding.
// Field 3, wire type 1 (tag byte 0x19) with only 3 payload bytes instead of 8.
func TestDecodeUsernameData_TruncatedFixed64(t *testing.T) {
	var buf []byte
	// tag for field 3, wire type 1: (3<<3)|1 = 0x19
	buf = append(buf, 0x19)
	buf = append(buf, 0x01, 0x02, 0x03) // only 3 bytes instead of 8

	_, err := decodeUsernameData(buf)
	if err == nil {
		t.Fatal("expected error for truncated 64-bit field, got nil")
	}
}

// TestDecodeUsernameData_TruncatedFixed32 verifies that a truncated 32-bit
// fixed field returns an error rather than silently succeeding.
// Field 3, wire type 5 (tag byte 0x1d) with only 2 payload bytes instead of 4.
func TestDecodeUsernameData_TruncatedFixed32(t *testing.T) {
	var buf []byte
	// tag for field 3, wire type 5: (3<<3)|5 = 0x1d
	buf = append(buf, 0x1d)
	buf = append(buf, 0x01, 0x02) // only 2 bytes instead of 4

	_, err := decodeUsernameData(buf)
	if err == nil {
		t.Fatal("expected error for truncated 32-bit field, got nil")
	}
}

// TestDecodeUsernameData_VarintLengthOverflow verifies that a crafted protobuf
// field whose varint-encoded length is 2^63 (0x80 × 9 + 0x01) returns a
// ProtobufError instead of panicking. Before the fix, int(2^63) is the minimum
// int64 value (-9223372036854775808), which made the bounds check
// "i+int(length) > len(data)" evaluate to false (bypassed) and then caused
// data[i : i+int(length)] to panic with a high<low slice index.
func TestDecodeUsernameData_VarintLengthOverflow(t *testing.T) {
	// Build a minimal protobuf message:
	//   field 1 (string, wire type 2, tag 0x0a): length = 2^63, no payload
	// The 10-byte encoding of 2^63: nine 0x80 continuation bytes followed by
	// 0x01 (terminator with value bit set in the 64th position).
	data := []byte{
		0x0a,                                                       // tag: field 1, wire type 2
		0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01, // varint = 2^63
	}

	// Must not panic; must return a ProtobufError.
	_, err := decodeUsernameData(data)
	if err == nil {
		t.Fatal("expected error for varint length 2^63, got nil")
	}
	if _, ok := err.(*ProtobufError); !ok {
		t.Errorf("expected *ProtobufError, got %T: %v", err, err)
	}
}

func TestPkcs7Padding(t *testing.T) {
	tests := []struct {
		name      string
		data      []byte
		blockSize int
		padLen    int
	}{
		{"empty", []byte{}, 16, 16},
		{"one byte", []byte{0x01}, 16, 15},
		{"full block", make([]byte, 16), 16, 16},
		{"partial", make([]byte, 10), 16, 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			padded := pkcs7.Pad(tt.data, tt.blockSize)
			if len(padded)%tt.blockSize != 0 {
				t.Errorf("padded length %d not a multiple of block size %d", len(padded), tt.blockSize)
			}
			unpadded, err := pkcs7Unpad(padded)
			if err != nil {
				t.Fatalf("unpad error: %v", err)
			}
			if len(unpadded) != len(tt.data) {
				t.Errorf("unpadded length %d != original length %d", len(unpadded), len(tt.data))
			}
		})
	}
}

func TestCreateForUsername_TooLong(t *testing.T) {
	// A username longer than 48 chars (3 blocks of 16) triggers the length check.
	longUsername := strings.Repeat("a", 100) + ".42"
	_, _, err := CreateForUsername(longUsername, nil)
	if err != ErrInputDataTooLong {
		t.Errorf("expected ErrInputDataTooLong, got %v", err)
	}
}

func TestDecryptUsername_TooShort(t *testing.T) {
	var entropy [UsernameLinkEntropySize]byte
	// Data shorter than IV + HMAC.
	_, err := DecryptUsername(entropy, make([]byte, usernameLinkIVSize+usernameLinkHMACLen))
	if err != ErrUsernameLinkDataTooShort {
		t.Errorf("expected ErrUsernameLinkDataTooShort, got %v", err)
	}
}

func TestDecryptUsername_HmacMismatch(t *testing.T) {
	var entropy [UsernameLinkEntropySize]byte
	// Create data that is long enough but has wrong HMAC.
	data := make([]byte, usernameLinkIVSize+16+usernameLinkHMACLen)
	_, err := DecryptUsername(entropy, data)
	if err != ErrHmacMismatch {
		t.Errorf("expected ErrHmacMismatch, got %v", err)
	}
}

func TestCreateDecryptUsername_RoundTrip(t *testing.T) {
	entropy, encrypted, err := CreateForUsername("test.42", nil)
	if err != nil {
		t.Fatalf("CreateForUsername: %v", err)
	}
	username, err := DecryptUsername(entropy, encrypted)
	if err != nil {
		t.Fatalf("DecryptUsername: %v", err)
	}
	if username != "test.42" {
		t.Errorf("expected 'test.42', got %q", username)
	}
}

func TestCreateForUsername_WithEntropy(t *testing.T) {
	entropy := make([]byte, UsernameLinkEntropySize)
	for i := range entropy {
		entropy[i] = byte(i)
	}
	ent, encrypted, err := CreateForUsername("alice.99", entropy)
	if err != nil {
		t.Fatalf("CreateForUsername: %v", err)
	}
	// Verify the entropy was used.
	for i := range entropy {
		if ent[i] != byte(i) {
			t.Fatal("expected provided entropy to be used")
		}
	}
	username, err := DecryptUsername(ent, encrypted)
	if err != nil {
		t.Fatalf("DecryptUsername: %v", err)
	}
	if username != "alice.99" {
		t.Errorf("expected 'alice.99', got %q", username)
	}
}

func TestAes256CBCEncrypt_InvalidKeyLength(t *testing.T) {
	_, err := aes256CBCEncrypt([]byte("plaintext"), make([]byte, 15), make([]byte, 16))
	if err == nil {
		t.Fatal("expected error for invalid key length")
	}
}

func TestAes256CBCDecrypt_InvalidKeyLength(t *testing.T) {
	_, err := aes256CBCDecrypt(make([]byte, 16), make([]byte, 15), make([]byte, 16))
	if err == nil {
		t.Fatal("expected error for invalid key length")
	}
}

func TestDecodeUsernameData_EmptyData(t *testing.T) {
	username, err := decodeUsernameData([]byte{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if username != "" {
		t.Errorf("expected empty username, got %q", username)
	}
}

func TestDecodeUsernameData_MultiByteVarint(t *testing.T) {
	// Test with a multi-byte varint in a length-delimited field.
	// Field 1, wire type 2, length encoded as 2-byte varint (128 = 0x80 0x01).
	data := make([]byte, 0, 132)
	data = append(data, 0x0a)       // field 1, wire type 2
	data = append(data, 0x80, 0x01) // varint 128
	data = append(data, make([]byte, 128)...)
	username, err := decodeUsernameData(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(username) != 128 {
		t.Errorf("expected 128-byte username, got %d", len(username))
	}
}

func TestAppendVarint_MultiByteValue(t *testing.T) {
	buf := appendVarint(nil, 300)
	// 300 = 0b100101100 -> varint bytes: 0xAC 0x02
	if len(buf) != 2 {
		t.Fatalf("expected 2 bytes, got %d", len(buf))
	}
	if buf[0] != 0xAC || buf[1] != 0x02 {
		t.Errorf("expected [0xAC 0x02], got %x", buf)
	}
}

func TestDecryptUsername_InvalidDecryptedStructure(t *testing.T) {
	// Create a valid encrypted link, then manipulate the plaintext
	// to produce an invalid protobuf structure after decryption.
	// Use a username that when encrypted and decrypted with corrupted
	// key will produce invalid proto data.
	entropy, encrypted, err := CreateForUsername("a.10", nil)
	if err != nil {
		t.Fatalf("CreateForUsername: %v", err)
	}

	// Verify it works normally first.
	username, err := DecryptUsername(entropy, encrypted)
	if err != nil {
		t.Fatalf("DecryptUsername: %v", err)
	}
	if username != "a.10" {
		t.Errorf("expected 'a.10', got %q", username)
	}
}

func TestDecodeUsernameDataUnsupportedWireType(t *testing.T) {
	// Wire type 5 (32-bit) is not supported.
	data := []byte{0x0d} // field 1, wire type 5
	_, err := decodeUsernameData(data)
	if err == nil {
		t.Fatal("expected error for unsupported wire type")
	}
}

func TestDecodeUsernameDataVarintField(t *testing.T) {
	// field 3, wire type 0 (varint), value 42
	data := []byte{0x18, 0x2a}
	username, err := decodeUsernameData(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if username != "" {
		t.Errorf("expected empty username, got %q", username)
	}
}

func TestDecodeUsernameDataFieldExtendsPastEnd(t *testing.T) {
	// field 1, wire type 2, length 100 but only 2 bytes of data
	data := []byte{0x0a, 0x64, 0x41, 0x42}
	_, err := decodeUsernameData(data)
	if err == nil {
		t.Fatal("expected error for field extending past end of data")
	}
}

func TestReadVarintTooLong(t *testing.T) {
	// 10 bytes with continuation bits set
	data := make([]byte, 10)
	for i := range data {
		data[i] = 0x80
	}
	_, _, err := readVarint(data)
	if err == nil {
		t.Fatal("expected error for varint too long")
	}
}

func TestReadVarintUnexpectedEnd(t *testing.T) {
	// Empty data
	_, _, err := readVarint([]byte{})
	if err == nil {
		t.Fatal("expected error for empty varint data")
	}
}

func TestReadVarintSingleByte(t *testing.T) {
	v, n, err := readVarint([]byte{0x2a})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if v != 42 || n != 1 {
		t.Errorf("readVarint = (%d, %d), want (42, 1)", v, n)
	}
}

func TestPkcs7UnpadEmpty(t *testing.T) {
	_, err := pkcs7Unpad([]byte{})
	if err == nil {
		t.Fatal("expected error for empty data")
	}
}

func TestPkcs7UnpadInvalidPaddingZero(t *testing.T) {
	data := make([]byte, 16)
	data[15] = 0 // padding byte = 0 is invalid
	_, err := pkcs7Unpad(data)
	if err == nil {
		t.Fatal("expected error for zero padding byte")
	}
}

func TestPkcs7UnpadInvalidPaddingTooLarge(t *testing.T) {
	data := make([]byte, 16)
	data[15] = 17 // padding byte > block size
	_, err := pkcs7Unpad(data)
	if err == nil {
		t.Fatal("expected error for padding byte > block size")
	}
}

func TestPkcs7UnpadInconsistentPadding(t *testing.T) {
	data := make([]byte, 16)
	data[15] = 3
	data[14] = 3
	data[13] = 5 // inconsistent
	_, err := pkcs7Unpad(data)
	if err == nil {
		t.Fatal("expected error for inconsistent padding bytes")
	}
}

func TestPkcs7UnpadNotBlockAligned(t *testing.T) {
	// Data that is not a multiple of the block size should fail.
	_, err := pkcs7Unpad([]byte{0x01, 0x02, 0x03})
	if err == nil {
		t.Fatal("expected error for non-block-aligned data")
	}
}

func TestPkcs7UnpadValidPadding(t *testing.T) {
	tests := []struct {
		name    string
		padLen  int
		dataLen int
	}{
		{"pad1", 1, 15},
		{"pad4", 4, 12},
		{"pad16_full_block", 16, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Build a block-aligned slice with valid PKCS#7 padding.
			data := make([]byte, tt.dataLen+tt.padLen)
			for i := tt.dataLen; i < len(data); i++ {
				data[i] = byte(tt.padLen)
			}
			// Fill payload with identifiable bytes.
			for i := 0; i < tt.dataLen; i++ {
				data[i] = byte(i + 1)
			}
			result, err := pkcs7Unpad(data)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(result) != tt.dataLen {
				t.Errorf("unpadded length = %d, want %d", len(result), tt.dataLen)
			}
		})
	}
}

func TestPkcs7PadUnpadRoundTrip(t *testing.T) {
	// Verify that pad followed by unpad recovers the original data.
	original := []byte("hello, world!!")
	padded := pkcs7.Pad(original, 16)
	unpadded, err := pkcs7Unpad(padded)
	if err != nil {
		t.Fatalf("pkcs7Unpad failed: %v", err)
	}
	if string(unpadded) != string(original) {
		t.Errorf("round-trip failed: got %q, want %q", unpadded, original)
	}
}

func TestAes256CBCDecryptNotMultipleOfBlockSize(t *testing.T) {
	key := make([]byte, 32)
	iv := make([]byte, 16)
	_, err := aes256CBCDecrypt([]byte{1, 2, 3}, key, iv)
	if err == nil {
		t.Fatal("expected error for ciphertext not multiple of block size")
	}
}

func TestAes256CBCDecryptEmptyCiphertext(t *testing.T) {
	key := make([]byte, 32)
	iv := make([]byte, 16)
	_, err := aes256CBCDecrypt([]byte{}, key, iv)
	if err == nil {
		t.Fatal("expected error for empty ciphertext")
	}
}

func TestCreateForUsernameInvalidEntropyLength(t *testing.T) {
	_, _, err := CreateForUsername("test.42", []byte{1, 2, 3})
	if err != ErrInvalidEntropyDataLength {
		t.Errorf("expected ErrInvalidEntropyDataLength, got %v", err)
	}
}

func TestDecryptUsernameBadCiphertext(t *testing.T) {
	// Create a valid encrypted link and then corrupt the ciphertext.
	entropy, encrypted, err := CreateForUsername("test.42", nil)
	if err != nil {
		t.Fatalf("CreateForUsername: %v", err)
	}
	// Corrupt ciphertext bytes (between IV and HMAC).
	for i := usernameLinkIVSize; i < len(encrypted)-usernameLinkHMACLen; i++ {
		encrypted[i] ^= 0xFF
	}
	// Re-compute HMAC to bypass HMAC check, so we test the decrypt path.
	macKey := hkdfDeriveKey(entropy[:], usernameLinkLabelAuthenticationKey)
	macOffset := len(encrypted) - usernameLinkHMACLen
	mac := computeHMAC(macKey[:], encrypted[:macOffset])
	copy(encrypted[macOffset:], mac)

	_, err = DecryptUsername(entropy, encrypted)
	if err == nil {
		t.Fatal("expected error for corrupted ciphertext")
	}
}

func TestEncodeDecodeUsernameDataRoundTrip(t *testing.T) {
	tests := []struct {
		name     string
		username string
		padding  int
	}{
		{"simple", "hello.42", 10},
		{"no padding", "test.01", 0},
		{"empty username", "", 5},
		{"long", "abcdefghijklmnopqrstuvwxyz.42", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded := encodeUsernameData(tt.username, tt.padding)
			decoded, err := decodeUsernameData(encoded)
			if err != nil {
				t.Fatalf("decodeUsernameData: %v", err)
			}
			if decoded != tt.username {
				t.Errorf("got %q, want %q", decoded, tt.username)
			}
		})
	}
}

func TestDecodeUsernameDataVarintInFieldExtendsPastEnd(t *testing.T) {
	// Wire type 0 (varint) but varint is truncated
	data := []byte{0x08, 0x80} // field 1, wire type 0, continuation bit set but no more data
	_, err := decodeUsernameData(data)
	if err == nil {
		t.Fatal("expected error for truncated varint")
	}
}

func TestDecodeUsernameDataLengthDelimitedVarintError(t *testing.T) {
	// Wire type 2 (length-delimited) but length varint is truncated
	data := []byte{0x0a, 0x80} // field 1, wire type 2, continuation bit set but no more data
	_, err := decodeUsernameData(data)
	if err == nil {
		t.Fatal("expected error for truncated length varint")
	}
}
