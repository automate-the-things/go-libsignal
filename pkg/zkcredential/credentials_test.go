package zkcredential

import (
	"testing"

	"github.com/gtank/ristretto255"
)

func TestDecodeCredential_WrongLength(t *testing.T) {
	_, err := DecodeCredential(make([]byte, 50))
	if err == nil {
		t.Fatal("expected error for wrong length")
	}
}

func TestDecodeCredential_InvalidScalarT(t *testing.T) {
	data := make([]byte, 96)
	// Set first 32 bytes (t scalar) to non-canonical value.
	for i := 0; i < 32; i++ {
		data[i] = 0xFF
	}
	_, err := DecodeCredential(data)
	if err == nil {
		t.Fatal("expected error for invalid scalar t")
	}
}

func TestDecodeCredential_InvalidPointU(t *testing.T) {
	data := make([]byte, 96)
	// Valid scalar t (all zeros is the zero scalar, which is canonical).
	// Invalid point U (bytes 32-63).
	for i := 32; i < 64; i++ {
		data[i] = 0xFF
	}
	_, err := DecodeCredential(data)
	if err == nil {
		t.Fatal("expected error for invalid point U")
	}
}

func TestDecodeCredential_InvalidPointV(t *testing.T) {
	data := make([]byte, 96)
	// Valid t (zeros) and U (zeros = identity), invalid V.
	for i := 64; i < 96; i++ {
		data[i] = 0xFF
	}
	_, err := DecodeCredential(data)
	if err == nil {
		t.Fatal("expected error for invalid point V")
	}
}

func TestEncodeDecodeCredential_RoundTrip(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_credential_roundtrip")
	sho.AbsorbAndRatchet([]byte("randomness"))

	t1 := sho.MustGetScalar()
	U := sho.MustGetPoint()
	V := sho.MustGetPoint()

	cred := &Credential{T: t1, U: U, V: V}
	encoded := EncodeCredential(cred)
	decoded, err := DecodeCredential(encoded)
	if err != nil {
		t.Fatalf("DecodeCredential failed: %v", err)
	}

	if decoded.T.Equal(cred.T) != 1 {
		t.Error("T scalar mismatch")
	}
	if decoded.U.Equal(cred.U) != 1 {
		t.Error("U point mismatch")
	}
	if decoded.V.Equal(cred.V) != 1 {
		t.Error("V point mismatch")
	}
}

func TestCredentialCore_TooManyAttributes(t *testing.T) {
	// Create a credential private key.
	sho := NewShoHmacSha256Ext("test_credential_core")
	sho.AbsorbAndRatchet([]byte("key material"))

	system := GetSystemParams()
	_ = system

	// Create more than NumSupportedAttrs points.
	M := make([]*ristretto255.Element, NumSupportedAttrs+1)
	for i := range M {
		M[i] = sho.MustGetPoint()
	}

	// Build a minimal CredentialPrivateKey.
	w := sho.MustGetScalar()
	wprime := sho.MustGetScalar()
	x0 := sho.MustGetScalar()
	x1 := sho.MustGetScalar()
	var y [NumSupportedAttrs]*ristretto255.Scalar
	for i := range y {
		y[i] = sho.MustGetScalar()
	}
	G := ristretto255.NewGeneratorElement()
	Wpoint := new(ristretto255.Element).ScalarMult(w, G)

	pk := &CredentialPrivateKey{
		W:      w,
		Wprime: wprime,
		X0:     x0,
		X1:     x1,
		Y:      y,
		Wpoint: Wpoint,
	}

	coreSho := NewShoHmacSha256Ext("core_sho")
	coreSho.AbsorbAndRatchet([]byte("randomness"))

	_, err := pk.CredentialCore(M, coreSho)
	if err == nil {
		t.Fatal("expected error for too many attributes")
	}
}

func TestZeroScalar_NonNil(t *testing.T) {
	// Construct a deterministically non-zero scalar with canonical value 1
	// (little-endian 32-byte encoding). This avoids any reliance on random
	// or pseudo-random generation landing on a non-zero value.
	one := make([]byte, 32)
	one[0] = 1
	s, err := ristretto255.NewScalar().SetCanonicalBytes(one)
	if err != nil {
		t.Fatalf("SetCanonicalBytes: %v", err)
	}

	zero := ristretto255.NewScalar()
	// Precondition: the scalar with value 1 must not be the zero scalar.
	if s.Equal(zero) == 1 {
		t.Fatal("precondition violated: scalar with canonical value 1 must not equal the zero scalar")
	}

	zeroScalar(s)
	// After zeroing, the scalar must equal the zero scalar.
	if s.Equal(zero) != 1 {
		t.Error("zeroScalar should set scalar to zero")
	}
}

func TestZeroScalar_Nil(t *testing.T) {
	// Should not panic on nil
	zeroScalar(nil)
}

func TestCredentialPrivateKey_Zeroize(t *testing.T) {
	var randomness [RandomnessLen]byte
	for i := range randomness {
		randomness[i] = byte(i + 1)
	}
	kp := GenerateCredentialKeyPair(randomness)
	if kp == nil {
		t.Fatal("expected non-nil key pair")
	}

	// Verify key is populated
	if kp.privateKey == nil {
		t.Fatal("expected non-nil private key before zeroize")
	}

	// Call Zeroize on the credential key pair (which calls private key Zeroize)
	kp.Zeroize()

	if kp.privateKey != nil {
		t.Error("privateKey should be nil after Zeroize")
	}
	if kp.publicKey != nil {
		t.Error("publicKey should be nil after Zeroize")
	}
}

func TestGenerateCredentialPrivateKeyFromSHO(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_gen_cred_from_sho")
	sho.AbsorbAndRatchet([]byte("randomness"))

	pk := generateCredentialPrivateKeyFromSHO(sho)
	if pk == nil {
		t.Fatal("expected non-nil credential private key")
	}
	if pk.W == nil {
		t.Error("expected non-nil W scalar")
	}
	if pk.Wprime == nil {
		t.Error("expected non-nil Wprime scalar")
	}
	for i, y := range pk.Y {
		if y == nil {
			t.Errorf("Y[%d] is nil", i)
		}
	}
}

func TestDecodeCredentialWrongLength(t *testing.T) {
	_, err := DecodeCredential(make([]byte, 32))
	if err == nil {
		t.Fatal("expected error for wrong length")
	}
}

func TestDecodeCredentialInvalidData(t *testing.T) {
	data := make([]byte, 96)
	for i := range data {
		data[i] = 0xFF
	}
	_, err := DecodeCredential(data)
	if err == nil {
		t.Fatal("expected error for invalid data")
	}
}

func TestCredentialCoreTooManyAttrs(t *testing.T) {
	var randomness [RandomnessLen]byte
	for i := range randomness {
		randomness[i] = 0x42
	}
	kp := GenerateCredentialKeyPair(randomness)
	priv := kp.PrivateKey()

	sho := NewShoHmacSha256Ext("too_many")
	sho.AbsorbAndRatchet(randomness[:])

	// NumSupportedAttrs + 1 points
	points := make([]*ristretto255.Element, NumSupportedAttrs+1)
	for i := range points {
		points[i] = ristretto255.NewGeneratorElement()
	}
	_, err := priv.CredentialCore(points, sho)
	if err == nil {
		t.Fatal("expected error for too many attributes")
	}
}

func TestGenerateCredentialKeyPairFromSHOWithStorage(t *testing.T) {
	t.Run("draws correct number of y-scalars", func(t *testing.T) {
		tests := []struct {
			name       string
			storageLen int
			numAttrs   int
		}{
			{"auth (4/3)", 4, 3},
			{"profileKey (4/4)", 4, 4},
			{"receipt (4/2)", 4, 2},
			{"pni (6/6)", 6, 6},
			{"expiringProfileKey (5/5)", 5, 5},
			{"authWithPni (5/5)", 5, 5},
			{"modern (7/7)", NumSupportedAttrs, NumSupportedAttrs},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				sho := NewShoHmacSha256Ext("test_storage_len")
				sho.AbsorbAndRatchet([]byte("seed"))
				kp := GenerateCredentialKeyPairFromSHOWithStorage(sho, tc.storageLen, tc.numAttrs)
				if kp == nil {
					t.Fatal("returned nil")
				}
				priv := kp.PrivateKey()
				if priv == nil {
					t.Fatal("private key is nil")
				}

				// Verify that only storageLen y-scalars are populated.
				for i := 0; i < tc.storageLen; i++ {
					if priv.Y[i] == nil {
						t.Errorf("Y[%d] is nil, expected populated for storageLen=%d", i, tc.storageLen)
					}
				}
				for i := tc.storageLen; i < NumSupportedAttrs; i++ {
					if priv.Y[i] != nil {
						t.Errorf("Y[%d] is non-nil, expected nil for storageLen=%d", i, tc.storageLen)
					}
				}

				// Verify that public key I array has correct entries populated.
				pub := kp.PublicKey()
				if pub == nil {
					t.Fatal("public key is nil")
				}
				computeCount := tc.numAttrs - 1
				if computeCount > NumSupportedAttrs-1 {
					computeCount = NumSupportedAttrs - 1
				}
				for i := 0; i < computeCount; i++ {
					if pub.I[i] == nil {
						t.Errorf("I[%d] is nil, expected populated for numAttrs=%d", i, tc.numAttrs)
					}
				}
				for i := computeCount; i < NumSupportedAttrs-1; i++ {
					if pub.I[i] != nil {
						t.Errorf("I[%d] is non-nil, expected nil for numAttrs=%d", i, tc.numAttrs)
					}
				}
			})
		}
	})

	t.Run("SHO state advances correctly per storageLen", func(t *testing.T) {
		// Two SHOs with same seed: one draws storageLen=4, the other storageLen=7.
		// After key generation, their SHO states must differ because they consumed
		// different numbers of scalars.
		sho4 := NewShoHmacSha256Ext("sho_advance_test")
		sho4.AbsorbAndRatchet([]byte("seed"))
		_ = GenerateCredentialKeyPairFromSHOWithStorage(sho4, 4, 3)

		sho7 := NewShoHmacSha256Ext("sho_advance_test")
		sho7.AbsorbAndRatchet([]byte("seed"))
		_ = GenerateCredentialKeyPairFromSHOWithStorage(sho7, 7, 7)

		// Next scalar from each SHO must differ since they consumed different amounts.
		next4 := sho4.MustGetScalar()
		next7 := sho7.MustGetScalar()
		if next4.Equal(next7) == 1 {
			t.Error("SHO states should differ after drawing different storageLen")
		}
	})

	t.Run("deterministic from same SHO state", func(t *testing.T) {
		sho1 := NewShoHmacSha256Ext("det_test")
		sho1.AbsorbAndRatchet([]byte("seed"))
		kp1 := GenerateCredentialKeyPairFromSHOWithStorage(sho1, 4, 3)

		sho2 := NewShoHmacSha256Ext("det_test")
		sho2.AbsorbAndRatchet([]byte("seed"))
		kp2 := GenerateCredentialKeyPairFromSHOWithStorage(sho2, 4, 3)

		if kp1.PublicKey().CW.Equal(kp2.PublicKey().CW) != 1 {
			t.Error("same SHO state with same params should produce identical CW")
		}
	})

	t.Run("modern wrapper matches direct call", func(t *testing.T) {
		// GenerateCredentialKeyPairFromSHO should produce the same result as
		// GenerateCredentialKeyPairFromSHOWithStorage(sho, 7, 7).
		sho1 := NewShoHmacSha256Ext("wrapper_test")
		sho1.AbsorbAndRatchet([]byte("seed"))
		kp1 := GenerateCredentialKeyPairFromSHO(sho1)

		sho2 := NewShoHmacSha256Ext("wrapper_test")
		sho2.AbsorbAndRatchet([]byte("seed"))
		kp2 := GenerateCredentialKeyPairFromSHOWithStorage(sho2, NumSupportedAttrs, NumSupportedAttrs)

		if kp1.PublicKey().CW.Equal(kp2.PublicKey().CW) != 1 {
			t.Error("wrapper and direct call should produce identical keys")
		}
		// Check all I values match.
		for i := 0; i < NumSupportedAttrs-1; i++ {
			if kp1.PublicKey().I[i].Equal(kp2.PublicKey().I[i]) != 1 {
				t.Errorf("I[%d] differs between wrapper and direct call", i)
			}
		}
	})
}

func TestLegacySystemParamsGenerate(t *testing.T) {
	params := GetLegacySystemParams()
	if params == nil {
		t.Fatal("GetLegacySystemParams returned nil")
	}
	if params.Gw == nil {
		t.Fatal("Gw is nil")
	}
	if params.Gwprime == nil {
		t.Fatal("Gwprime is nil")
	}
	if params.Gx0 == nil {
		t.Fatal("Gx0 is nil")
	}
	if params.Gx1 == nil {
		t.Fatal("Gx1 is nil")
	}
	if params.GV == nil {
		t.Fatal("GV is nil")
	}
	if params.Gz == nil {
		t.Fatal("Gz is nil")
	}
	for i, gy := range params.Gy {
		if gy == nil {
			t.Fatalf("Gy[%d] is nil", i)
		}
	}
	for i, gm := range params.Gm {
		if gm == nil {
			t.Fatalf("Gm[%d] is nil", i)
		}
	}
}

func TestLegacySystemParamsDeterministic(t *testing.T) {
	params1 := GetLegacySystemParams()
	params2 := parseLegacySystemParams()
	if params1.Gw.Equal(params2.Gw) != 1 {
		t.Fatal("legacy system params are not deterministic")
	}
	if params1.Gz.Equal(params2.Gz) != 1 {
		t.Fatal("legacy Gz is not deterministic")
	}
	for i := 0; i < LegacyNumSupportedAttrs; i++ {
		if params1.Gy[i].Equal(params2.Gy[i]) != 1 {
			t.Fatalf("legacy Gy[%d] is not deterministic", i)
		}
	}
	for i := 0; i < 5; i++ {
		if params1.Gm[i].Equal(params2.Gm[i]) != 1 {
			t.Fatalf("legacy Gm[%d] is not deterministic", i)
		}
	}
}

func TestLegacySystemParamsDiffersFromModern(t *testing.T) {
	legacy := GetLegacySystemParams()
	modern := GetSystemParams()

	// Legacy uses a different SHO label, so all points must differ.
	if legacy.Gw.Equal(modern.Gw) == 1 {
		t.Error("legacy Gw should differ from modern Gw (different SHO labels)")
	}
	if legacy.GV.Equal(modern.GV) == 1 {
		t.Error("legacy GV should differ from modern GV")
	}
}

func TestLegacySystemParamsHasSixGyPoints(t *testing.T) {
	if LegacyNumSupportedAttrs != 6 {
		t.Fatalf("LegacyNumSupportedAttrs = %d, want 6", LegacyNumSupportedAttrs)
	}
	params := GetLegacySystemParams()
	for i, gy := range params.Gy {
		if gy == nil {
			t.Fatalf("legacy Gy[%d] is nil", i)
		}
	}
}
