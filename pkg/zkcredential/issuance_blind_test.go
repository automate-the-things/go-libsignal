package zkcredential

import (
	"bytes"
	"testing"

	"github.com/gtank/ristretto255"
)

func TestGenerateBlindingKeyPair_Valid(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_blinding_keypair")
	sho.AbsorbAndRatchet([]byte("randomness"))

	bkp, err := GenerateBlindingKeyPair(sho)
	if err != nil {
		t.Fatalf("GenerateBlindingKeyPair failed: %v", err)
	}
	if bkp == nil || bkp.PrivKey == nil || bkp.PubKey == nil {
		t.Fatal("expected non-nil key pair components")
	}
}

func TestBlindedPoint_StripNonce(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_strip_nonce")
	sho.AbsorbAndRatchet([]byte("randomness"))

	r := sho.MustGetScalar()
	d1 := sho.MustGetPoint()
	d2 := sho.MustGetPoint()

	bp := &BlindedPoint{R: r, D1: d1, D2: d2}
	stripped := bp.StripNonce()

	if stripped.D1.Equal(d1) != 1 {
		t.Error("D1 mismatch after StripNonce")
	}
	if stripped.D2.Equal(d2) != 1 {
		t.Error("D2 mismatch after StripNonce")
	}
}

func TestBlindedAttribute_StripNonce(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_strip_nonce_attr")
	sho.AbsorbAndRatchet([]byte("randomness"))

	bp0 := &BlindedPoint{
		R:  sho.MustGetScalar(),
		D1: sho.MustGetPoint(),
		D2: sho.MustGetPoint(),
	}
	bp1 := &BlindedPoint{
		R:  sho.MustGetScalar(),
		D1: sho.MustGetPoint(),
		D2: sho.MustGetPoint(),
	}

	ba := &BlindedAttribute{BlindedPoints: [2]*BlindedPoint{bp0, bp1}}
	stripped := ba.StripNonce()

	if stripped.BlindedPoints[0].D1.Equal(bp0.D1) != 1 {
		t.Error("D1[0] mismatch after StripNonce")
	}
	if stripped.BlindedPoints[1].D2.Equal(bp1.D2) != 1 {
		t.Error("D2[1] mismatch after StripNonce")
	}
}

func TestBlindingPrivateKey_Zeroize(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_blinding_priv")
	sho.AbsorbAndRatchet([]byte("data"))
	bkp, err := GenerateBlindingKeyPair(sho)
	if err != nil {
		t.Fatalf("GenerateBlindingKeyPair failed: %v", err)
	}

	bkp.PrivKey.Zeroize()

	if bkp.PrivKey.Y != nil {
		t.Error("Y should be nil after Zeroize")
	}
}

func TestBlindingKeyPair_Zeroize(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_blinding_kp")
	sho.AbsorbAndRatchet([]byte("data"))
	bkp, err := GenerateBlindingKeyPair(sho)
	if err != nil {
		t.Fatalf("GenerateBlindingKeyPair failed: %v", err)
	}

	bkp.Zeroize()

	if bkp.PrivKey != nil {
		t.Error("PrivKey should be nil after Zeroize")
	}
	if bkp.PubKey != nil {
		t.Error("PubKey should be nil after Zeroize")
	}
}

func TestBlindingKeyPair_Zeroize_NilPrivKey(t *testing.T) {
	bkp := &BlindingKeyPair{PrivKey: nil, PubKey: nil}
	bkp.Zeroize() // must not panic
}

func TestEncodeDecodeBlindedCredential_RoundTrip(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_blinded_cred_roundtrip")
	sho.AbsorbAndRatchet([]byte("data"))

	// Build a BlindedCredential from random scalars/points.
	T := sho.MustGetScalar()
	U := sho.MustGetPoint()
	S1 := sho.MustGetPoint()
	S2 := sho.MustGetPoint()

	cred := &BlindedCredential{T: T, U: U, S1: S1, S2: S2}
	encoded := EncodeBlindedCredential(cred)

	if len(encoded) != 128 {
		t.Fatalf("expected 128 bytes, got %d", len(encoded))
	}

	decoded, err := DecodeBlindedCredential(encoded)
	if err != nil {
		t.Fatalf("DecodeBlindedCredential failed: %v", err)
	}

	if decoded.T.Equal(T) != 1 {
		t.Error("T mismatch")
	}
	if decoded.U.Equal(U) != 1 {
		t.Error("U mismatch")
	}
	if decoded.S1.Equal(S1) != 1 {
		t.Error("S1 mismatch")
	}
	if decoded.S2.Equal(S2) != 1 {
		t.Error("S2 mismatch")
	}
}

func TestDecodeBlindedCredential_TooShort(t *testing.T) {
	_, err := DecodeBlindedCredential(make([]byte, 64))
	if err == nil {
		t.Fatal("expected error for too-short input")
	}
}

func TestEncodeBlindedIssuanceProof_Valid(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_blinded_proof")
	sho.AbsorbAndRatchet([]byte("data"))

	cred := &BlindedCredential{
		T:  sho.MustGetScalar(),
		U:  sho.MustGetPoint(),
		S1: sho.MustGetPoint(),
		S2: sho.MustGetPoint(),
	}
	proof := &BlindedIssuanceProof{
		Credential:  cred,
		PokshoProof: []byte{0x01, 0x02, 0x03},
	}

	encoded := EncodeBlindedIssuanceProof(proof)
	if len(encoded) != 128+3 {
		t.Errorf("encoded length = %d, want 131", len(encoded))
	}
}

func TestEncodeDecodeBlindedPoint_RoundTrip(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_blinded_point")
	sho.AbsorbAndRatchet([]byte("data"))

	d1 := sho.MustGetPoint()
	d2 := sho.MustGetPoint()
	bp := &BlindedPoint{D1: d1, D2: d2}

	encoded := EncodeBlindedPoint(bp)
	if len(encoded) != 64 {
		t.Fatalf("expected 64 bytes, got %d", len(encoded))
	}

	decoded, err := DecodeBlindedPoint(encoded)
	if err != nil {
		t.Fatalf("DecodeBlindedPoint failed: %v", err)
	}
	if decoded.D1.Equal(d1) != 1 {
		t.Error("D1 mismatch")
	}
	if decoded.D2.Equal(d2) != 1 {
		t.Error("D2 mismatch")
	}
}

func TestDecodeBlindedPoint_TooShort(t *testing.T) {
	_, err := DecodeBlindedPoint(make([]byte, 32))
	if err == nil {
		t.Fatal("expected error for too-short input")
	}
}

func TestEncodeDecodeBlindingPublicKey_RoundTrip(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_blinding_pubkey")
	sho.AbsorbAndRatchet([]byte("data"))

	pk := sho.MustGetPoint()
	bpk := &BlindingPublicKey{Ypoint: pk}

	encoded := EncodeBlindingPublicKey(bpk)
	if len(encoded) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(encoded))
	}

	decoded, err := DecodeBlindingPublicKey(encoded)
	if err != nil {
		t.Fatalf("DecodeBlindingPublicKey failed: %v", err)
	}
	if decoded.Ypoint.Equal(pk) != 1 {
		t.Error("Ypoint mismatch")
	}
}

func TestDecodeBlindingPublicKey_TooShort(t *testing.T) {
	_, err := DecodeBlindingPublicKey(make([]byte, 16))
	if err == nil {
		t.Fatal("expected error for too-short input")
	}
}

func TestEncodeBlindedPoint_Content(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_encode_blinded_pt")
	sho.AbsorbAndRatchet([]byte("seed"))

	d1 := sho.MustGetPoint()
	d2 := sho.MustGetPoint()
	bp := &BlindedPoint{D1: d1, D2: d2}

	encoded := EncodeBlindedPoint(bp)

	d1Bytes := d1.Bytes()
	d2Bytes := d2.Bytes()
	expected := append(d1Bytes, d2Bytes...)

	if !bytes.Equal(encoded, expected) {
		t.Error("EncodeBlindedPoint produced unexpected bytes")
	}
}

// TestBlindedIssuanceSerializationRoundTrip checks that a BlindedIssuanceProof
// survives an encode/decode round trip.
func TestBlindedIssuanceSerializationRoundTrip(t *testing.T) {
	var serverRandomness [RandomnessLen]byte
	for i := range serverRandomness {
		serverRandomness[i] = 0x60
	}
	var clientRandomness [RandomnessLen]byte
	for i := range clientRandomness {
		clientRandomness[i] = 0x61
	}
	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x62
	}

	label := []byte("TestBlindedIssuanceSerial_20231011")
	credKeyPair := GenerateCredentialKeyPair(serverRandomness)

	blindingSHO := NewShoHmacSha256Ext("TestBlindedIssuanceSerial_Blinding")
	blindingSHO.AbsorbAndRatchet(clientRandomness[:])
	blindingKP, err := GenerateBlindingKeyPair(blindingSHO)
	if err != nil {
		t.Fatalf("GenerateBlindingKeyPair: %v", err)
	}

	// Use AddBlindedAttribute (two-point attribute) to exercise that code path.
	nonceSHO := NewShoHmacSha256Ext("TestBlindedIssuanceSerial_Nonce")
	nonceSHO.AbsorbAndRatchet(clientRandomness[:])

	point := NewShoSha256Ext("test_serial_room").MustGetPoint()
	bp0, err := blindingKP.Blind(&PointAttribute{Point: point}, nonceSHO)
	if err != nil {
		t.Fatalf("Blind[0]: %v", err)
	}
	bp1, err := blindingKP.Blind(&PointAttribute{Point: point}, nonceSHO)
	if err != nil {
		t.Fatalf("Blind[1]: %v", err)
	}

	blindedAttr := &BlindedAttribute{BlindedPoints: [2]*BlindedPoint{bp0, bp1}}
	blindedAttrNoNonce := blindedAttr.StripNonce()

	issuanceBuilder := NewIssuanceProofBuilder(label)
	blindedBuilder := NewBlindedIssuanceProofBuilder(issuanceBuilder)
	if err := blindedBuilder.AddBlindedAttribute(blindedAttrNoNonce); err != nil {
		t.Fatalf("AddBlindedAttribute: %v", err)
	}
	blindedProof, err := blindedBuilder.Issue(credKeyPair, blindingKP.PubKey, issueRandomness)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	t.Run("simple_encode_decode_round_trip", func(t *testing.T) {
		encoded := EncodeBlindedIssuanceProof(blindedProof)
		if len(encoded) == 0 {
			t.Fatal("EncodeBlindedIssuanceProof returned empty bytes")
		}
		decoded, err := DecodeBlindedIssuanceProof(encoded)
		if err != nil {
			t.Fatalf("DecodeBlindedIssuanceProof: %v", err)
		}
		if decoded.Credential.T.Equal(blindedProof.Credential.T) != 1 {
			t.Fatal("T mismatch after round-trip")
		}
	})

	t.Run("bincode_encode_decode_round_trip", func(t *testing.T) {
		bincoded := EncodeBlindedIssuanceProofBincode(blindedProof)
		if len(bincoded) == 0 {
			t.Fatal("EncodeBlindedIssuanceProofBincode returned empty bytes")
		}
		decodedBincode, off, err := DecodeBlindedIssuanceProofBincode(bincoded)
		if err != nil {
			t.Fatalf("DecodeBlindedIssuanceProofBincode: %v", err)
		}
		if off != len(bincoded) {
			t.Fatalf("consumed %d bytes, want %d", off, len(bincoded))
		}
		if decodedBincode.Credential.T.Equal(blindedProof.Credential.T) != 1 {
			t.Fatal("T mismatch after bincode round-trip")
		}
	})

	t.Run("simple_decode_too_short", func(t *testing.T) {
		if _, err := DecodeBlindedIssuanceProof([]byte{0x01, 0x02}); err == nil {
			t.Fatal("expected error for too-short input")
		}
	})

	t.Run("bincode_decode_too_short", func(t *testing.T) {
		if _, _, err := DecodeBlindedIssuanceProofBincode([]byte{0x01}); err == nil {
			t.Fatal("expected error for too-short bincode input")
		}
	})
}

// TestBlindedIssuanceVerify_InvalidProof exercises the Verify error path.
func TestBlindedIssuanceVerify_InvalidProof(t *testing.T) {
	var serverRandomness [RandomnessLen]byte
	for i := range serverRandomness {
		serverRandomness[i] = 0x70
	}
	var clientRandomness [RandomnessLen]byte
	for i := range clientRandomness {
		clientRandomness[i] = 0x71
	}
	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x72
	}

	label := []byte("TestBlindedIssuanceVerifyInvalid_20231011")
	credKeyPair := GenerateCredentialKeyPair(serverRandomness)

	blindingSHO := NewShoHmacSha256Ext("TestBlindedIssuanceVerifyInvalid_Blinding")
	blindingSHO.AbsorbAndRatchet(clientRandomness[:])
	blindingKP, err := GenerateBlindingKeyPair(blindingSHO)
	if err != nil {
		t.Fatalf("GenerateBlindingKeyPair: %v", err)
	}

	nonceSHO := NewShoHmacSha256Ext("TestBlindedIssuanceVerifyInvalid_Nonce")
	nonceSHO.AbsorbAndRatchet(clientRandomness[:])
	point := NewShoSha256Ext("room_invalid").MustGetPoint()
	blindedPoint, err := blindingKP.Blind(&PointAttribute{Point: point}, nonceSHO)
	if err != nil {
		t.Fatalf("Blind: %v", err)
	}
	blindedPointNoNonce := blindedPoint.StripNonce()

	issuanceBuilder := NewIssuanceProofBuilder(label)
	blindedBuilder := NewBlindedIssuanceProofBuilder(issuanceBuilder)
	if err := blindedBuilder.AddBlindedRevealedAttribute(blindedPointNoNonce); err != nil {
		t.Fatalf("AddBlindedRevealedAttribute: %v", err)
	}
	blindedProof, err := blindedBuilder.Issue(credKeyPair, blindingKP.PubKey, issueRandomness)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Corrupt the proof to trigger verification failure.
	if len(blindedProof.PokshoProof) > 0 {
		blindedProof.PokshoProof[0] ^= 0xFF
	}

	verifyBuilder := NewIssuanceProofBuilder(label)
	verifyBlindedBuilder := NewBlindedIssuanceProofBuilder(verifyBuilder)
	if err := verifyBlindedBuilder.AddBlindedRevealedAttribute(blindedPointNoNonce); err != nil {
		t.Fatalf("AddBlindedRevealedAttribute (verify): %v", err)
	}
	_, err = verifyBlindedBuilder.Verify(credKeyPair.PublicKey(), blindingKP, blindedProof)
	if err == nil {
		t.Fatal("expected verification failure for corrupted proof")
	}
}

func TestBlindedPointStripNonce(t *testing.T) {
	sho := NewShoSha256Ext("strip_nonce")
	r := sho.MustGetScalar()
	d1 := sho.MustGetPoint()
	d2 := sho.MustGetPoint()

	bp := &BlindedPoint{R: r, D1: d1, D2: d2}
	stripped := bp.StripNonce()
	if stripped.D1.Equal(d1) != 1 || stripped.D2.Equal(d2) != 1 {
		t.Error("StripNonce should preserve D1 and D2")
	}
}

func TestBlindedAttributeStripNonce(t *testing.T) {
	sho := NewShoSha256Ext("strip_nonce_attr")
	bp1 := &BlindedPoint{
		R:  sho.MustGetScalar(),
		D1: sho.MustGetPoint(),
		D2: sho.MustGetPoint(),
	}
	bp2 := &BlindedPoint{
		R:  sho.MustGetScalar(),
		D1: sho.MustGetPoint(),
		D2: sho.MustGetPoint(),
	}
	ba := &BlindedAttribute{BlindedPoints: [2]*BlindedPoint{bp1, bp2}}
	stripped := ba.StripNonce()
	if stripped.BlindedPoints[0].D1.Equal(bp1.D1) != 1 {
		t.Error("stripped point 0 D1 mismatch")
	}
	if stripped.BlindedPoints[1].D2.Equal(bp2.D2) != 1 {
		t.Error("stripped point 1 D2 mismatch")
	}
}

func TestGenerateBlindingKeyPair(t *testing.T) {
	sho := NewShoHmacSha256Ext("blinding_keygen")
	bkp, err := GenerateBlindingKeyPair(sho)
	if err != nil {
		t.Fatalf("GenerateBlindingKeyPair: %v", err)
	}
	if bkp.PrivKey == nil || bkp.PubKey == nil {
		t.Fatal("blinding key pair has nil components")
	}
}

func TestBlindingKeyPairBlind(t *testing.T) {
	sho := NewShoHmacSha256Ext("blind_test")
	bkp, _ := GenerateBlindingKeyPair(sho)

	point := NewShoSha256Ext("attr_point").MustGetPoint()
	attr := &PointAttribute{Point: point}

	blindSho := NewShoHmacSha256Ext("blind_op")
	bp, err := bkp.Blind(attr, blindSho)
	if err != nil {
		t.Fatalf("Blind: %v", err)
	}
	if bp.R == nil || bp.D1 == nil || bp.D2 == nil {
		t.Fatal("blinded point has nil components")
	}
}

func TestBlindingKeyPairEncrypt(t *testing.T) {
	sho := NewShoHmacSha256Ext("encrypt_test_bkp")
	bkp, _ := GenerateBlindingKeyPair(sho)

	attrSho := NewShoSha256Ext("attr_for_encrypt")
	m1 := attrSho.MustGetPoint()
	m2 := attrSho.MustGetPoint()
	attr := PointPairAttribute{m1, m2}

	encSho := NewShoHmacSha256Ext("encrypt_op")
	ba, err := bkp.Encrypt(attr, encSho)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if ba.BlindedPoints[0] == nil || ba.BlindedPoints[1] == nil {
		t.Fatal("blinded attribute has nil points")
	}
}

func TestBlindedIssuanceFlow(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	for i := range keyRandomness {
		keyRandomness[i] = 0x42
	}
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	label := []byte("Signal_TestBlindedIssuance")

	// Server-side builder
	serverBuilder := NewIssuanceProofBuilder(label)
	serverBuilder.AddPublicAttribute(PublicAttributeBytes([]byte("pub_attr")))

	blindedBuilder := NewBlindedIssuanceProofBuilder(serverBuilder)

	// Client generates blinding key pair
	blindSho := NewShoHmacSha256Ext("client_blind_key")
	bkp, _ := GenerateBlindingKeyPair(blindSho)

	// Client blinds attribute
	attrSho := NewShoSha256Ext("blinded_attr")
	m1 := attrSho.MustGetPoint()
	m2 := attrSho.MustGetPoint()
	attr := PointPairAttribute{m1, m2}

	encSho := NewShoHmacSha256Ext("blind_encrypt_op")
	ba, _ := bkp.Encrypt(attr, encSho)
	stripped := ba.StripNonce()

	err := blindedBuilder.AddBlindedAttribute(stripped)
	if err != nil {
		t.Fatalf("AddBlindedAttribute: %v", err)
	}

	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x44
	}
	proof, err := blindedBuilder.Issue(credKeyPair, bkp.PubKey, issueRandomness)
	if err != nil {
		t.Fatalf("Blinded Issue: %v", err)
	}
	if proof.Credential == nil {
		t.Fatal("blinded credential is nil")
	}

	// Client verifies and decrypts
	clientBuilder := NewIssuanceProofBuilder(label)
	clientBuilder.AddPublicAttribute(PublicAttributeBytes([]byte("pub_attr")))
	clientBlindedBuilder := NewBlindedIssuanceProofBuilder(clientBuilder)
	if err := clientBlindedBuilder.AddBlindedAttribute(stripped); err != nil {
		t.Fatal(err)
	}

	cred, err := clientBlindedBuilder.Verify(credKeyPair.PublicKey(), bkp, proof)
	if err != nil {
		t.Fatalf("Blinded Verify: %v", err)
	}
	if cred == nil {
		t.Fatal("decrypted credential is nil")
	}
}

func TestBlindedIssuanceProofVerifyWrongSize(t *testing.T) {
	label := []byte("Signal_TestBlindedWrongSize")
	innerBuilder := NewIssuanceProofBuilder(label)
	blindedBuilder := NewBlindedIssuanceProofBuilder(innerBuilder)

	blindSho := NewShoHmacSha256Ext("bkp_wrong_size")
	bkp, _ := GenerateBlindingKeyPair(blindSho)

	var keyRandomness [RandomnessLen]byte
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	proof := &BlindedIssuanceProof{
		Credential: &BlindedCredential{
			T:  ristretto255.NewScalar(),
			U:  ristretto255.NewIdentityElement(),
			S1: ristretto255.NewIdentityElement(),
			S2: ristretto255.NewIdentityElement(),
		},
		PokshoProof: []byte{1, 2, 3},
	}
	_, err := blindedBuilder.Verify(credKeyPair.PublicKey(), bkp, proof)
	if err == nil {
		t.Fatal("expected error for wrong proof size")
	}
}

func TestBlindedRevealedAttributeTooMany(t *testing.T) {
	label := []byte("too_many_blind")
	innerBuilder := NewIssuanceProofBuilder(label)
	// Add max non-blinded attributes
	attrSho := NewShoSha256Ext("fill_attrs")
	for i := 0; i < 3; i++ {
		m1 := attrSho.MustGetPoint()
		m2 := attrSho.MustGetPoint()
		if err := innerBuilder.AddAttribute(PointPairAttribute{m1, m2}); err != nil {
			t.Fatal(err)
		}
	}
	blindedBuilder := NewBlindedIssuanceProofBuilder(innerBuilder)

	// This should exceed NumSupportedAttrs
	bp := &BlindedPointWithoutNonce{
		D1: ristretto255.NewGeneratorElement(),
		D2: ristretto255.NewGeneratorElement(),
	}
	err := blindedBuilder.AddBlindedRevealedAttribute(bp)
	if err == nil {
		t.Fatal("expected error for too many attributes")
	}
}
