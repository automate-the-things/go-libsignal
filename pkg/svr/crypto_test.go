package svr

import (
	"bytes"
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/util/crypto/secret/secrettest"

	"github.com/gtank/ristretto255"
)

func TestArrXOR(t *testing.T) {
	t.Run("basic xor", func(t *testing.T) {
		from := []byte{0xFF, 0x00, 0xAA}
		into := []byte{0x00, 0xFF, 0x55}
		arrXOR(from, into)
		want := []byte{0xFF, 0xFF, 0xFF}
		for i := range want {
			if into[i] != want[i] {
				t.Fatalf("byte %d: got %02x, want %02x", i, into[i], want[i])
			}
		}
	})

	t.Run("xor with self is zero", func(t *testing.T) {
		data := []byte{1, 2, 3, 4}
		into := make([]byte, len(data))
		copy(into, data)
		arrXOR(data, into)
		for i, b := range into {
			if b != 0 {
				t.Fatalf("byte %d: got %02x, want 0", i, b)
			}
		}
	})
}

func TestArrXORPanic(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for mismatched lengths")
		}
	}()
	arrXOR([]byte{1}, []byte{1, 2})
}

func TestScalarsSummingTo(t *testing.T) {
	for n := 1; n <= 5; n++ {
		target := randomScalar()
		shares := scalarsSummingTo(n, target)
		if len(shares) != n {
			t.Fatalf("n=%d: got %d shares", n, len(shares))
		}
		sum := ristretto255.NewScalar()
		for _, s := range shares {
			sum.Add(sum, s)
		}
		if sum.Equal(target) != 1 {
			t.Fatalf("n=%d: shares do not sum to target", n)
		}
	}
}

func TestScalarsSummingToPanic(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for n <= 0")
		}
	}()
	scalarsSummingTo(0, ristretto255.NewScalar())
}

func TestBytesXORingTo(t *testing.T) {
	target := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	for n := 1; n <= 5; n++ {
		shares := bytesXORingTo(n, target)
		if len(shares) != n {
			t.Fatalf("n=%d: got %d shares", n, len(shares))
		}
		result := make([]byte, len(target))
		for _, share := range shares {
			if len(share) != len(target) {
				t.Fatalf("n=%d: share has wrong length", n)
			}
			arrXOR(share, result)
		}
		for i := range target {
			if result[i] != target[i] {
				t.Fatalf("n=%d: XOR result mismatch at byte %d", n, i)
			}
		}
	}
}

func TestBytesXORingToPanic(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for n <= 0")
		}
	}()
	bytesXORingTo(0, []byte{1})
}

// testPassword builds an SVR password fixture of the length production uses.
// Every caller of NewOPRFBackup4 / NewRestore1 in Signal passes
// BackupKey.DeriveForwardSecrecyPassword output, which is always 32 bytes
// (docs/backup/account-keys.md). Fixtures match that length so the tests
// exercise the same key size as production -- and so they stay inside the
// FIPS 140-3 gate, which rejects HKDF keys shorter than 112 bits
// (docs/FIPS.md).
func testPassword(label string) []byte {
	pw := make([]byte, 32)
	copy(pw, label)
	return pw
}

func TestPasswordToUniformInput(t *testing.T) {
	t.Run("deterministic", func(t *testing.T) {
		a := passwordToUniformInput(testPassword("password"))
		b := passwordToUniformInput(testPassword("password"))
		if a != b {
			t.Fatal("same password should produce same output")
		}
	})

	t.Run("different passwords", func(t *testing.T) {
		a := passwordToUniformInput(testPassword("password1"))
		b := passwordToUniformInput(testPassword("password2"))
		if a == b {
			t.Fatal("different passwords should produce different output")
		}
	})
}

func TestUint64ToBeBytes(t *testing.T) {
	got := uint64ToBeBytes(0x0102030405060708)
	want := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestDecodeElementInvalid(t *testing.T) {
	_, err := decodeElement([]byte{0xFF, 0xFF})
	if err == nil {
		t.Fatal("expected error for invalid element bytes")
	}
}

func TestDecodeScalarInvalid(t *testing.T) {
	_, err := decodeScalar([]byte{0xFF, 0xFF})
	if err == nil {
		t.Fatal("expected error for invalid scalar bytes")
	}
}

func TestDecodeElementValid(t *testing.T) {
	pt := ristretto255.NewIdentityElement().ScalarBaseMult(randomScalar())
	encoded := pt.Bytes()
	decoded, err := decodeElement(encoded)
	if err != nil {
		t.Fatalf("decodeElement failed: %v", err)
	}
	if decoded.Equal(pt) != 1 {
		t.Fatal("decoded element does not match original")
	}
}

func TestDecodeScalarValid(t *testing.T) {
	s := randomScalar()
	encoded := s.Bytes()
	decoded, err := decodeScalar(encoded)
	if err != nil {
		t.Fatalf("decodeScalar failed: %v", err)
	}
	if decoded.Equal(s) != 1 {
		t.Fatal("decoded scalar does not match original")
	}
}

func TestKDF32And64(t *testing.T) {
	info := []byte("test-info")
	// kdf concatenates input1||input2 into the HKDF IKM. Production always
	// feeds it 32- or 64-byte key material, so the fixtures do too rather
	// than the six-byte strings they used to carry.
	input1 := bytes.Repeat([]byte{0x11}, 32)
	input2 := bytes.Repeat([]byte{0x22}, 32)

	t.Run("kdf32 deterministic", func(t *testing.T) {
		a := kdf32(info, input1, input2)
		b := kdf32(info, input1, input2)
		if a != b {
			t.Fatal("kdf32 should be deterministic")
		}
	})

	t.Run("kdf64 deterministic", func(t *testing.T) {
		a := kdf64(info, input1, input2)
		b := kdf64(info, input1, input2)
		if a != b {
			t.Fatal("kdf64 should be deterministic")
		}
	})

	t.Run("different info", func(t *testing.T) {
		a := kdf32([]byte("info-a"), input1, input2)
		b := kdf32([]byte("info-b"), input1, input2)
		if a == b {
			t.Fatal("different info should produce different keys")
		}
	})
}

func TestBytesXORingTo_SingleElement(t *testing.T) {
	target := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	shares := bytesXORingTo(1, target)
	if len(shares) != 1 {
		t.Fatalf("got %d shares, want 1", len(shares))
	}
	if !bytes.Equal(shares[0], target) {
		t.Error("single share should equal target")
	}
}

func TestKDF_NilInput2(t *testing.T) {
	info := []byte("test")
	// A 32-byte input1 matches what production hands kdf; a four-byte one is
	// below the 112-bit HKDF key floor the FIPS 140-3 gate enforces.
	input1 := bytes.Repeat([]byte{0x33}, 32)

	a := kdf32(info, input1, nil)
	b := kdf32(info, input1, nil)
	if a != b {
		t.Fatal("kdf32 with nil input2 should be deterministic")
	}
}

func TestRandomScalar_NonZero(t *testing.T) {
	s := randomScalar()
	if s.Equal(ristretto255.NewScalar()) == 1 {
		t.Error("random scalar should not be zero (extremely unlikely)")
	}
}

func TestScalarsSummingTo_SingleElement(t *testing.T) {
	target := randomScalar()
	shares := scalarsSummingTo(1, target)
	if len(shares) != 1 {
		t.Fatalf("got %d shares, want 1", len(shares))
	}
	if shares[0].Equal(target) != 1 {
		t.Error("single share should equal target")
	}
}

func TestAuthCommitments_Deterministic(t *testing.T) {
	serverIDs := []uint64{1, 2}
	input := passwordToUniformInput(testPassword("password"))
	kOprf := randomScalar()
	ap := authPt(&input, kOprf)

	c1 := authCommitments(serverIDs, &input, ap)
	c2 := authCommitments(serverIDs, &input, ap)

	for i := range c1 {
		if c1[i].scalar.Equal(c2[i].scalar) != 1 {
			t.Fatalf("scalar %d mismatch", i)
		}
		if c1[i].point.Equal(c2[i].point) != 1 {
			t.Fatalf("point %d mismatch", i)
		}
	}
}

func TestAuthSecret_Deterministic(t *testing.T) {
	input := passwordToUniformInput(testPassword("pass"))
	pt := ristretto255.NewIdentityElement().ScalarBaseMult(randomScalar())

	a := authSecret(&input, pt)
	defer a.Destroy()
	b := authSecret(&input, pt)
	defer b.Destroy()
	if !secrettest.Same(t, a, b) {
		t.Error("authSecret should be deterministic")
	}
}

func TestInputHashPt_Deterministic(t *testing.T) {
	input := passwordToUniformInput(testPassword("test"))
	pt1 := inputHashPt(&input)
	pt2 := inputHashPt(&input)
	if pt1.Equal(pt2) != 1 {
		t.Error("inputHashPt should be deterministic")
	}
}

func TestUint64ToBeBytes_Zero(t *testing.T) {
	got := uint64ToBeBytes(0)
	want := [8]byte{}
	if got != want {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestUint64ToBeBytes_MaxValue(t *testing.T) {
	got := uint64ToBeBytes(0xFFFFFFFFFFFFFFFF)
	want := [8]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	if got != want {
		t.Errorf("got %v, want %v", got, want)
	}
}
