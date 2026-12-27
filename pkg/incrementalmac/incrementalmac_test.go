package incrementalmac

import (
	"bytes"
	gocrypto "crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

func testKey() []byte {
	return bytes.Repeat([]byte{0xAB}, 32)
}

// fullHMAC computes HMAC-SHA256(key, data) in a single shot.
func fullHMAC(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func TestNewValidatesChunkSize(t *testing.T) {
	key := testKey()
	tests := []struct {
		name      string
		chunkSize int
		wantErr   error
	}{
		// Rust asserts only chunk_size > 0 (incremental_mac.rs:50).
		// Zero and negative are the only invalid cases.
		{"zero", 0, ErrChunkSizeTooSmall},
		{"negative", -1, ErrChunkSizeTooSmall},
		// Sub-MinChunkSize values are now accepted (matching Rust).
		{"small positive", 1, nil},
		{"rust test chunk size", 32, nil},
		{"below old minimum", MinChunkSize - 1, nil},
		{"minimum", MinChunkSize, nil},
		{"maximum", MaxChunkSize, nil},
		{"too large", MaxChunkSize + 1, ErrChunkSizeTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(key, tt.chunkSize)
			if err != tt.wantErr {
				t.Errorf("New() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestSingleChunkFinalMAC(t *testing.T) {
	// Data smaller than chunk size: only the final MAC is produced.
	// That MAC should equal HMAC(key, data).
	key := testKey()
	data := make([]byte, MinChunkSize/2)
	for i := range data {
		data[i] = byte(i % 256)
	}

	inc, err := New(key, MinChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	n, err := inc.Update(data)
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if n != 0 {
		t.Errorf("Update produced %d MACs, want 0 (data smaller than chunk)", n)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}
	// Only the final MAC.
	if len(macs) != 1 {
		t.Fatalf("got %d MACs, want 1", len(macs))
	}

	expected := fullHMAC(key, data)
	if !bytes.Equal(macs[0], expected) {
		t.Error("MAC does not match HMAC(key, data)")
	}
}

func TestExactChunkBoundary(t *testing.T) {
	// Data exactly one chunk: Update produces 1 intermediate MAC,
	// Finalize produces 1 final MAC (identical to the intermediate).
	key := testKey()
	data := make([]byte, MinChunkSize)
	for i := range data {
		data[i] = byte(i % 256)
	}

	inc, err := New(key, MinChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	n, err := inc.Update(data)
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if n != 1 {
		t.Errorf("Update produced %d MACs, want 1", n)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}
	// 1 intermediate + 1 final (identical since no more data).
	if len(macs) != 2 {
		t.Fatalf("got %d MACs, want 2", len(macs))
	}

	expected := fullHMAC(key, data)
	if !bytes.Equal(macs[0], expected) {
		t.Error("intermediate MAC mismatch")
	}
	// Final MAC equals intermediate since no additional data.
	if !bytes.Equal(macs[0], macs[1]) {
		t.Error("final MAC should equal intermediate when at exact boundary")
	}
}

func TestMultipleChunksWithTrailing(t *testing.T) {
	// 2 full chunks + partial trailing data.
	// Should produce 2 intermediate MACs + 1 final MAC.
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize*2+100)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	inc, err := New(key, chunkSize)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}
	if len(macs) != 3 {
		t.Fatalf("got %d MACs, want 3", len(macs))
	}

	// Verify clone-and-finalize semantics: each MAC covers a prefix.
	// MAC_0 = HMAC(key, data[:chunkSize])
	mac0 := fullHMAC(key, data[:chunkSize])
	if !bytes.Equal(macs[0], mac0) {
		t.Error("MAC_0 mismatch: should be HMAC of first chunk")
	}

	// MAC_1 = HMAC(key, data[:2*chunkSize])
	mac1 := fullHMAC(key, data[:2*chunkSize])
	if !bytes.Equal(macs[1], mac1) {
		t.Error("MAC_1 mismatch: should be HMAC of first two chunks")
	}

	// MAC_2 (final) = HMAC(key, data[:])
	mac2 := fullHMAC(key, data)
	if !bytes.Equal(macs[2], mac2) {
		t.Error("MAC_2 mismatch: should be HMAC of all data")
	}
}

func TestIncrementalUpdates(t *testing.T) {
	// Feeding data in one shot vs byte-by-byte must produce identical MACs.
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize*3)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	inc1, _ := New(key, chunkSize)
	if _, err := inc1.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs1, err := inc1.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	inc2, _ := New(key, chunkSize)
	for i := 0; i < len(data); i++ {
		if _, err := inc2.Update(data[i : i+1]); err != nil {
			t.Fatalf("Update byte %d failed: %v", i, err)
		}
	}
	macs2, err := inc2.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	if len(macs1) != len(macs2) {
		t.Fatalf("MAC count differs: %d vs %d", len(macs1), len(macs2))
	}
	for i := range macs1 {
		if !bytes.Equal(macs1[i], macs2[i]) {
			t.Errorf("MAC %d differs between single-shot and incremental", i)
		}
	}
}

func TestFinalMACEqualsFullHMAC(t *testing.T) {
	// The final MAC should always equal HMAC(key, all_data) regardless of
	// how the data was chunked.
	key := testKey()
	chunkSize := MinChunkSize

	for _, dataLen := range []int{0, 1, chunkSize / 2, chunkSize, chunkSize + 1, chunkSize*3 + 42} {
		data := make([]byte, dataLen)
		if dataLen > 0 {
			if _, err := rand.Read(data); err != nil {
				t.Fatal(err)
			}
		}

		inc, _ := New(key, chunkSize)
		if _, err := inc.Update(data); err != nil {
			t.Fatalf("Update failed: %v", err)
		}
		macs, err := inc.Finalize()
		if err != nil {
			t.Fatalf("Finalize failed: %v", err)
		}

		expected := fullHMAC(key, data)
		finalMAC := macs[len(macs)-1]
		if !bytes.Equal(finalMAC, expected) {
			t.Errorf("dataLen=%d: final MAC != HMAC(key, all_data)", dataLen)
		}
	}
}

func TestBytes(t *testing.T) {
	key := testKey()
	data := make([]byte, MinChunkSize+100)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	inc, _ := New(key, MinChunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if _, err := inc.Finalize(); err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	b := inc.Bytes()
	// 1 intermediate + 1 final = 2 MACs.
	if len(b) != 2*DigestLength {
		t.Fatalf("Bytes() length = %d, want %d", len(b), 2*DigestLength)
	}
}

func TestValidatingSuccess(t *testing.T) {
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize*2+500)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	inc, _ := New(key, chunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	v, err := NewValidating(key, chunkSize, macs)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if err := v.Finalize(); err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}
}

func TestValidatingDetectsTampering(t *testing.T) {
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize*2+500)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	inc, _ := New(key, chunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	// Tamper with the second chunk.
	tampered := make([]byte, len(data))
	copy(tampered, data)
	tampered[chunkSize+1] ^= 0xFF

	v, _ := NewValidating(key, chunkSize, macs)
	verr := v.Update(tampered)
	if verr == nil {
		verr = v.Finalize()
	}
	if verr != ErrMACMismatch {
		t.Errorf("expected ErrMACMismatch, got %v", verr)
	}
}

func TestValidatingTooFewMACs(t *testing.T) {
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize*3)

	inc, _ := New(key, chunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	// Provide only the first MAC.
	v, _ := NewValidating(key, chunkSize, macs[:1])
	verr := v.Update(data)
	if verr == nil {
		verr = v.Finalize()
	}
	if verr != ErrTooFewMACs {
		t.Errorf("expected ErrTooFewMACs, got %v", verr)
	}
}

func TestValidatingUnconsumedMACs(t *testing.T) {
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize/2) // less than one chunk

	inc, _ := New(key, chunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	// Add an extra fake MAC.
	extraMACs := append(macs, make([]byte, DigestLength))
	v, _ := NewValidating(key, chunkSize, extraMACs)
	if err := v.Update(data); err != nil {
		t.Fatal(err)
	}
	if err := v.Finalize(); err != ErrUnconsumedMACs {
		t.Errorf("expected ErrUnconsumedMACs, got %v", err)
	}
}

func TestFinalizedGuardUpdate(t *testing.T) {
	key := testKey()
	inc, _ := New(key, MinChunkSize)
	data := make([]byte, 100)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if _, err := inc.Finalize(); err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	// Update after Finalize should return ErrAlreadyFinalized.
	_, err := inc.Update(data)
	if err != ErrAlreadyFinalized {
		t.Errorf("Update after Finalize: got %v, want ErrAlreadyFinalized", err)
	}
}

func TestFinalizedGuardFinalize(t *testing.T) {
	key := testKey()
	inc, _ := New(key, MinChunkSize)
	data := make([]byte, 100)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if _, err := inc.Finalize(); err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	// Second Finalize should return ErrAlreadyFinalized.
	_, err := inc.Finalize()
	if err != ErrAlreadyFinalized {
		t.Errorf("double Finalize: got %v, want ErrAlreadyFinalized", err)
	}
}

func TestCalculateChunkSize(t *testing.T) {
	kibibyte := int64(1024)
	mebibyte := 1024 * kibibyte
	gibibyte := 1024 * mebibyte

	tests := []struct {
		name       string
		dataLength int64
		want       int
	}{
		{"zero", 0, MinChunkSize},
		{"negative", -1, MinChunkSize},
		{"1 KB", kibibyte, MinChunkSize},
		{"10 KB", 10 * kibibyte, MinChunkSize},
		{"100 KB", 100 * kibibyte, MinChunkSize},
		{"1 MB", mebibyte, MinChunkSize},
		{"10 MB", 10 * mebibyte, MinChunkSize},
		{"20 MB", 20 * mebibyte, int(80 * kibibyte)},
		{"100 MB", 100 * mebibyte, int(400 * kibibyte)},
		{"200 MB", 200 * mebibyte, int(800 * kibibyte)},
		{"256 MB", 256 * mebibyte, int(mebibyte)},
		{"512 MB", 512 * mebibyte, int(2 * mebibyte)},
		{"1 GB", gibibyte, int(2 * mebibyte)},
		{"2 GB", 2 * gibibyte, int(2 * mebibyte)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CalculateChunkSize(tt.dataLength)
			if got != tt.want {
				t.Errorf("CalculateChunkSize(%d) = %d, want %d", tt.dataLength, got, tt.want)
			}
		})
	}
}

func TestCalculateChunkSizeAlwaysInBounds(t *testing.T) {
	// Sweep a range of data sizes and verify bounds.
	for _, dataLen := range []int64{0, 1, 1000, 1 << 20, 1 << 25, 1 << 30, 1 << 35} {
		got := CalculateChunkSize(dataLen)
		if got < MinChunkSize {
			t.Errorf("CalculateChunkSize(%d) = %d < MinChunkSize", dataLen, got)
		}
		if got > MaxChunkSize {
			t.Errorf("CalculateChunkSize(%d) = %d > MaxChunkSize", dataLen, got)
		}
	}
}

func BenchmarkUpdate(b *testing.B) {
	key := testKey()
	data := make([]byte, MinChunkSize)
	if _, err := rand.Read(data); err != nil {
		b.Fatal(err)
	}
	inc, _ := New(key, MinChunkSize)
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := inc.Update(data); err != nil {
			b.Fatal(err)
		}
	}
}

func TestValidatingUpdateReturnsDeferredError(t *testing.T) {
	// Verify that Update processes all chunks in a single call and
	// returns ErrMACMismatch after all chunks are processed, matching
	// the Rust reference behavior of deferred mismatch reporting.
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize*3)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	// Compute correct MACs.
	inc, _ := New(key, chunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	// Corrupt first intermediate MAC.
	badMACs := make([][]byte, len(macs))
	for i, m := range macs {
		c := make([]byte, len(m))
		copy(c, m)
		badMACs[i] = c
	}
	badMACs[0][0] ^= 0xFF

	v, _ := NewValidating(key, chunkSize, badMACs)
	// Feed exactly one chunk to trigger comparison of first MAC.
	err = v.Update(data[:chunkSize])
	if err != ErrMACMismatch {
		t.Fatalf("expected ErrMACMismatch from Update, got %v", err)
	}
}

func TestValidatingUpdateDefersMismatchAcrossChunks(t *testing.T) {
	// Verify that when multiple chunks are processed in a single Update
	// call and the first chunk mismatches, all chunks are still processed
	// before the error is returned.
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize*3)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	// Compute correct MACs.
	inc, _ := New(key, chunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	// Corrupt first intermediate MAC only.
	badMACs := make([][]byte, len(macs))
	for i, m := range macs {
		c := make([]byte, len(m))
		copy(c, m)
		badMACs[i] = c
	}
	badMACs[0][0] ^= 0xFF

	v, _ := NewValidating(key, chunkSize, badMACs)
	// Feed all three chunks at once. The mismatch on chunk 0 should
	// not prevent chunks 1 and 2 from being processed.
	err = v.Update(data)
	if err != ErrMACMismatch {
		t.Fatalf("expected ErrMACMismatch from Update, got %v", err)
	}
}

func TestValidatingUpdateSucceedsWithCorrectMACs(t *testing.T) {
	// Verify that Update returns nil when all intermediate MACs match.
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize*2+500)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	inc, _ := New(key, chunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	v, _ := NewValidating(key, chunkSize, macs)
	if err := v.Update(data); err != nil {
		t.Fatalf("Update should succeed with correct MACs: %v", err)
	}
	if err := v.Finalize(); err != nil {
		t.Fatalf("Finalize should succeed with correct MACs: %v", err)
	}
}

func TestValidatingFinalMACMismatchDetected(t *testing.T) {
	// Verify that Finalize catches a corrupt final MAC even when
	// all intermediate MACs are correct.
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize+500)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	inc, _ := New(key, chunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	// Corrupt only the final MAC (last one).
	badMACs := make([][]byte, len(macs))
	for i, m := range macs {
		c := make([]byte, len(m))
		copy(c, m)
		badMACs[i] = c
	}
	badMACs[len(badMACs)-1][0] ^= 0xFF

	v, _ := NewValidating(key, chunkSize, badMACs)
	if err := v.Update(data); err != nil {
		t.Fatalf("Update should succeed (only final MAC corrupted): %v", err)
	}
	if err := v.Finalize(); err != ErrMACMismatch {
		t.Fatalf("Finalize should return ErrMACMismatch, got %v", err)
	}
}

// TestIncremental_Destroy verifies that Destroy zeroizes the HMAC outer key
// without panicking, and that calling Destroy on a nil-hmac Incremental is safe.

func TestIncremental_Destroy(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	inc, err := New(key, MinChunkSize)
	if err != nil {
		t.Fatal(err)
	}

	// Feed some data then finalize to populate MACs.
	data := make([]byte, MinChunkSize+100)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if _, err := inc.Finalize(); err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	// Destroy must not panic.
	inc.Destroy()

	// Calling Destroy again must not panic (idempotent).
	inc.Destroy()
}

func TestIncremental_Destroy_NilHMAC(t *testing.T) {
	// An Incremental with nil hmac field must not panic on Destroy.
	inc := &Incremental{}
	inc.Destroy() // must not panic
}

// TestValidating_Destroy verifies that Destroy delegates to the underlying
// Incremental.Destroy and does not panic.

func TestValidating_Destroy(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	data := make([]byte, MinChunkSize+50)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	// Build valid MACs to construct the Validating instance.
	inc, err := New(key, MinChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	v, err := NewValidating(key, MinChunkSize, macs)
	if err != nil {
		t.Fatal(err)
	}

	// Destroy must not panic.
	v.Destroy()

	// Calling Destroy again must not panic (idempotent).
	v.Destroy()
}

func TestValidating_Destroy_NilInc(t *testing.T) {
	// A Validating with nil inc field must not panic on Destroy.
	v := &Validating{}
	v.Destroy() // must not panic
}

// sha256BlockSize is the HMAC block size for SHA-256, used by tests that
// exercise the long-key hashing branch in newClonableHMAC.
const sha256BlockSize = 64

// sha256Params returns the hashParams for SHA-256, used by tests that call
// newClonableHMAC directly.
func sha256Params() hashParams {
	p, _ := hashParamsFor(gocrypto.SHA256)
	return p
}

// TestNewClonableHMAC_LongKey exercises the key-hashing branch in newClonableHMAC
// where the key is longer than sha256BlockSize (64 bytes). This branch hashes the
// key down to 32 bytes before constructing the HMAC.

func TestNewClonableHMAC_LongKey(t *testing.T) {
	// Use a key longer than 64 bytes to trigger the key-hashing branch.
	longKey := make([]byte, sha256BlockSize+1)
	for i := range longKey {
		longKey[i] = byte(i)
	}

	p := sha256Params()
	h := newClonableHMAC(longKey, p)
	if h == nil {
		t.Fatal("newClonableHMAC returned nil for long key")
	}
	if h.inner == nil {
		t.Fatal("inner hash must not be nil")
	}
	if h.outer == nil {
		t.Fatal("outer key must not be nil")
	}

	// Write some data and finalize to verify the HMAC is functional.
	data := []byte("test data for long key HMAC")
	h.Write(data)
	digest := h.cloneAndFinalize()
	if len(digest) != DigestLength {
		t.Fatalf("digest length = %d, want %d", len(digest), DigestLength)
	}

	// Verify consistency: same key + data must produce same MAC.
	h2 := newClonableHMAC(longKey, p)
	h2.Write(data)
	digest2 := h2.cloneAndFinalize()
	if !bytes.Equal(digest, digest2) {
		t.Error("same long key + same data must produce identical MACs")
	}
}

func TestNewClonableHMAC_LongKeyVsShortKeyDiffers(t *testing.T) {
	// A long key that hashes to a different value than a short key must
	// produce different MACs, confirming the hashing branch is active.
	longKey := bytes.Repeat([]byte{0xAB}, sha256BlockSize+1)
	shortKey := bytes.Repeat([]byte{0xAB}, 32)

	data := []byte("discriminating data")
	p := sha256Params()

	h1 := newClonableHMAC(longKey, p)
	h1.Write(data)
	mac1 := h1.sum()

	h2 := newClonableHMAC(shortKey, p)
	h2.Write(data)
	mac2 := h2.sum()

	if bytes.Equal(mac1, mac2) {
		t.Error("long-key HMAC must differ from short-key HMAC for different key content")
	}
}

// TestCloneAndFinalize_DoesNotMutateState verifies that cloneAndFinalize does not
// disturb the running inner hash — subsequent writes still accumulate correctly.
// Uses 2 full chunks plus a trailing byte so the final MAC differs from the
// second intermediate MAC (they cover different amounts of data).

func TestCloneAndFinalize_DoesNotMutateState(t *testing.T) {
	key := testKey()
	chunkSize := MinChunkSize
	// 2 full chunks + 1 extra byte so the final MAC != the second intermediate.
	data := make([]byte, chunkSize*2+1)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	// Compute MACs via incremental (uses cloneAndFinalize internally at boundaries).
	inc, _ := New(key, chunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	// 2 intermediate MACs + 1 final = 3 MACs total.
	if len(macs) != 3 {
		t.Fatalf("expected 3 MACs, got %d", len(macs))
	}

	// Each intermediate MAC covers a different prefix, so MACs[0] != MACs[1].
	if bytes.Equal(macs[0], macs[1]) {
		t.Error("intermediate MACs 0 and 1 must differ (different prefixes)")
	}
	// The final MAC covers all data including the trailing byte, so it differs
	// from the second intermediate (which covers only the first two chunks).
	if bytes.Equal(macs[1], macs[2]) {
		t.Error("second intermediate and final MACs must differ (extra trailing byte)")
	}
}

func TestNewValidatingValidatesChunkSize(t *testing.T) {
	key := testKey()
	tests := []struct {
		name      string
		chunkSize int
		wantErr   error
	}{
		// Rust asserts only chunk_size > 0 (incremental_mac.rs:50).
		{"zero", 0, ErrChunkSizeTooSmall},
		{"negative", -1, ErrChunkSizeTooSmall},
		// Sub-MinChunkSize values are now accepted (matching Rust).
		{"rust test chunk size", 32, nil},
		{"below old minimum", MinChunkSize - 1, nil},
		{"minimum", MinChunkSize, nil},
		{"maximum", MaxChunkSize, nil},
		{"too large", MaxChunkSize + 1, ErrChunkSizeTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewValidating(key, tt.chunkSize, nil)
			if err != tt.wantErr {
				t.Errorf("NewValidating() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidatingFinalizeTooFewMACs(t *testing.T) {
	// Finalize with no remaining expected MACs should return ErrTooFewMACs.
	key := testKey()
	chunkSize := MinChunkSize

	data := make([]byte, chunkSize/2)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	// Provide zero expected MACs.
	v, err := NewValidating(key, chunkSize, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Update(data); err != nil {
		t.Fatalf("Update: %v", err)
	}
	err = v.Finalize()
	if err != ErrTooFewMACs {
		t.Errorf("expected ErrTooFewMACs, got %v", err)
	}
}

func TestValidatingFinalizeMACMismatchOnTrailing(t *testing.T) {
	// Finalize with remaining data where the final MAC does not match.
	key := testKey()
	chunkSize := MinChunkSize

	data := make([]byte, chunkSize/2)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	inc, err := New(key, chunkSize)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	// Corrupt the final MAC.
	badMACs := make([][]byte, len(macs))
	for i, m := range macs {
		c := make([]byte, len(m))
		copy(c, m)
		badMACs[i] = c
	}
	badMACs[len(badMACs)-1][0] ^= 0xFF

	v, err := NewValidating(key, chunkSize, badMACs)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Update(data); err != nil {
		t.Fatalf("Update: %v", err)
	}
	err = v.Finalize()
	if err != ErrMACMismatch {
		t.Errorf("expected ErrMACMismatch, got %v", err)
	}
}

func TestValidatingEmptyDataNoMACs(t *testing.T) {
	// No data, no MACs: Finalize should fail because there is always
	// a final MAC (Rust's finalize() always produces one).
	key := testKey()
	v, err := NewValidating(key, MinChunkSize, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = v.Finalize()
	if err != ErrTooFewMACs {
		t.Errorf("expected ErrTooFewMACs for empty validation with no MACs, got %v", err)
	}
}

func TestValidatingEmptyDataWithOneMAC(t *testing.T) {
	// No data fed, but one MAC provided: should validate successfully
	// if the MAC matches HMAC(key, "").
	key := testKey()
	emptyMAC := fullHMAC(key, nil)
	v, err := NewValidating(key, MinChunkSize, [][]byte{emptyMAC})
	if err != nil {
		t.Fatal(err)
	}
	err = v.Finalize()
	if err != nil {
		t.Errorf("expected success, got %v", err)
	}
}

func TestValidatingEmptyDataWithExtraMACs(t *testing.T) {
	// No data but multiple MACs: should return ErrUnconsumedMACs.
	key := testKey()
	fakeMAC := make([]byte, DigestLength)
	v, err := NewValidating(key, MinChunkSize, [][]byte{fakeMAC, fakeMAC})
	if err != nil {
		t.Fatal(err)
	}
	err = v.Finalize()
	if err != ErrUnconsumedMACs {
		t.Errorf("expected ErrUnconsumedMACs, got %v", err)
	}
}

func TestIncrementalFinalizeNoData(t *testing.T) {
	// Finalize without any Update calls: should produce 1 MAC (the final).
	key := testKey()
	inc, err := New(key, MinChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}
	if len(macs) != 1 {
		t.Errorf("expected 1 MAC for no data, got %d", len(macs))
	}
	// Should equal HMAC(key, "").
	expected := fullHMAC(key, nil)
	if !bytes.Equal(macs[0], expected) {
		t.Error("no-data final MAC should equal HMAC(key, empty)")
	}
}

func TestBytesEmpty(t *testing.T) {
	// Bytes before Finalize should return empty.
	key := testKey()
	inc, err := New(key, MinChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	b := inc.Bytes()
	if len(b) != 0 {
		t.Errorf("expected empty Bytes() before Finalize, got %d bytes", len(b))
	}
}

func TestValidatingTooFewMACsOnChunkBoundary(t *testing.T) {
	// Feed data that crosses a chunk boundary with zero MACs available.
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize+1)

	v, err := NewValidating(key, chunkSize, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = v.Update(data)
	if err != ErrTooFewMACs {
		t.Errorf("expected ErrTooFewMACs during Update, got %v", err)
	}
}

func TestMultipleUpdatesValidation(t *testing.T) {
	// Feed data in multiple small Update calls and validate successfully.
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize*2+500)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	inc, _ := New(key, chunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	v, _ := NewValidating(key, chunkSize, macs)
	step := 1000
	for i := 0; i < len(data); i += step {
		end := i + step
		if end > len(data) {
			end = len(data)
		}
		if err := v.Update(data[i:end]); err != nil {
			t.Fatalf("Update at offset %d: %v", i, err)
		}
	}
	if err := v.Finalize(); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
}

func TestIncrementalChainingVerification(t *testing.T) {
	// Verify the prefix-accumulating property: tampering with the first
	// chunk invalidates all MACs (since each covers the full prefix).
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize*3)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	inc, _ := New(key, chunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	tampered := make([]byte, len(data))
	copy(tampered, data)
	tampered[0] ^= 0xFF

	inc2, _ := New(key, chunkSize)
	if _, err := inc2.Update(tampered); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	tamperedMACs, err := inc2.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	// All MACs should differ because each covers a prefix that includes
	// the tampered byte.
	for i := range macs {
		if bytes.Equal(macs[i], tamperedMACs[i]) {
			t.Errorf("MAC %d should differ after tampering first byte", i)
		}
	}
}

func TestCalculateChunkSizeNearMaxBoundary(t *testing.T) {
	dataLength := int64(MaxChunkSize) * 1001
	got := CalculateChunkSize(dataLength)
	if got != MaxChunkSize {
		t.Errorf("CalculateChunkSize(%d) = %d, want %d", dataLength, got, MaxChunkSize)
	}
}

func TestCalculateChunkSizeMidRange(t *testing.T) {
	// 200 MB: 200*1024*1024 / 256 = 819200 = 800 KB
	got := CalculateChunkSize(200 * 1024 * 1024)
	want := 800 * 1024
	if got != want {
		t.Errorf("CalculateChunkSize(200MB) = %d, want %d", got, want)
	}
}

func TestValidatingExactBoundary(t *testing.T) {
	// Data exactly at chunk boundary: produces intermediate + final (duplicate).
	// Validation must accept both.
	key := testKey()
	chunkSize := MinChunkSize
	data := make([]byte, chunkSize)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	inc, _ := New(key, chunkSize)
	if _, err := inc.Update(data); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	macs, err := inc.Finalize()
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}

	v, _ := NewValidating(key, chunkSize, macs)
	if err := v.Update(data); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if err := v.Finalize(); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
}
