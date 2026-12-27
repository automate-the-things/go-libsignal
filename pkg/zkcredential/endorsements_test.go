package zkcredential

import (
	"testing"

	"github.com/gtank/ristretto255"
)

func TestGenerateServerRootKeyPair_Valid(t *testing.T) {
	var randomness [RandomnessLen]byte
	for i := range randomness {
		randomness[i] = byte(i + 1)
	}
	kp, err := GenerateServerRootKeyPair(randomness)
	if err != nil {
		t.Fatalf("GenerateServerRootKeyPair failed: %v", err)
	}
	if kp == nil {
		t.Fatal("expected non-nil key pair")
	}
	if kp.PublicKey() == nil {
		t.Fatal("expected non-nil public key")
	}
}

func TestGenerateServerRootKeyPair_Deterministic(t *testing.T) {
	var randomness [RandomnessLen]byte
	for i := range randomness {
		randomness[i] = byte(i)
	}
	kp1, err := GenerateServerRootKeyPair(randomness)
	if err != nil {
		t.Fatalf("first call failed: %v", err)
	}
	kp2, err := GenerateServerRootKeyPair(randomness)
	if err != nil {
		t.Fatalf("second call failed: %v", err)
	}

	// Same randomness should produce same public key.
	if kp1.Public.PK.Equal(kp2.Public.PK) != 1 {
		t.Fatal("expected same key pair from same randomness")
	}
}

func TestServerRootKeyPair_DeriveKey(t *testing.T) {
	var randomness [RandomnessLen]byte
	for i := range randomness {
		randomness[i] = byte(i + 1)
	}
	rkp, err := GenerateServerRootKeyPair(randomness)
	if err != nil {
		t.Fatalf("GenerateServerRootKeyPair failed: %v", err)
	}

	tagInfo := NewShoHmacSha256Ext("test_tag_info")
	tagInfo.AbsorbAndRatchet([]byte("some public attributes"))

	dkp, err := rkp.DeriveKey(tagInfo)
	if err != nil {
		t.Fatalf("DeriveKey failed: %v", err)
	}
	if dkp == nil {
		t.Fatal("expected non-nil derived key pair")
	}
	if dkp.Public == nil {
		t.Fatal("expected non-nil derived public key")
	}
}

func TestServerRootPublicKey_DeriveKey(t *testing.T) {
	var randomness [RandomnessLen]byte
	for i := range randomness {
		randomness[i] = byte(i + 2)
	}
	rkp, err := GenerateServerRootKeyPair(randomness)
	if err != nil {
		t.Fatalf("GenerateServerRootKeyPair failed: %v", err)
	}

	tagInfo := NewShoHmacSha256Ext("test_tag_info")
	tagInfo.AbsorbAndRatchet([]byte("some attributes"))

	dpk, err := rkp.PublicKey().DeriveKey(tagInfo)
	if err != nil {
		t.Fatalf("DeriveKey failed: %v", err)
	}
	if dpk == nil {
		t.Fatal("expected non-nil derived public key")
	}
}

func TestNewClientDecryptionKeyFromBlinding_Valid(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_decrypt_key")
	sho.AbsorbAndRatchet([]byte("randomness"))
	scalar := sho.MustGetScalar()

	key := NewClientDecryptionKeyFromBlinding(scalar)
	if key == nil {
		t.Fatal("expected non-nil decryption key")
	}
	if key.aInv == nil {
		t.Fatal("expected non-nil inverse scalar")
	}
}

func TestNewClientDecryptionKeyForFirstPoint_InvertsA1(t *testing.T) {
	domain := newTestDomain("DecKeyFirstPointTest")
	sho := NewShoHmacSha256Ext("dec_key_first_point_test")
	kp, err := DeriveKeyPair(sho, domain)
	if err != nil {
		t.Fatalf("DeriveKeyPair failed: %v", err)
	}

	key := NewClientDecryptionKeyForFirstPoint(kp)
	if key == nil {
		t.Fatal("expected non-nil decryption key")
	}
	// Verify that aInv * A1 = 1 (scalar identity).
	product := ristretto255.NewScalar().Multiply(key.aInv, kp.A1)
	var scalarOne [32]byte
	scalarOne[0] = 1
	one, err := new(ristretto255.Scalar).SetCanonicalBytes(scalarOne[:])
	if err != nil {
		t.Fatal(err)
	}
	if product.Equal(one) != 1 {
		t.Fatal("expected aInv * A1 = 1")
	}
}

func TestServerRootKeyPairFromRaw(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_raw_keypair")
	sho.AbsorbAndRatchet([]byte("randomness"))
	sk := sho.MustGetScalar()

	kp := ServerRootKeyPairFromRaw(sk)
	if kp == nil {
		t.Fatal("expected non-nil key pair")
	}
	if kp.Public == nil || kp.Public.PK == nil {
		t.Fatal("expected non-nil public key")
	}
}

func TestServerRootPublicKeyFromRaw_RoundTrip(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_raw_pubkey")
	sho.AbsorbAndRatchet([]byte("randomness"))
	pk := sho.MustGetPoint()

	rpk := ServerRootPublicKeyFromRaw(pk)
	if rpk == nil {
		t.Fatal("expected non-nil root public key")
	}
	if rpk.PK.Equal(pk) != 1 {
		t.Fatal("public key mismatch")
	}
}

func TestServerRootPublicKeyFromRaw(t *testing.T) {
	pk := ristretto255.NewGeneratorElement()
	rpk := ServerRootPublicKeyFromRaw(pk)
	if rpk == nil {
		t.Fatal("ServerRootPublicKeyFromRaw returned nil")
	}
	if rpk.PK.Equal(pk) != 1 {
		t.Error("PK mismatch")
	}
}

func TestNewClientDecryptionKeyForFirstPoint(t *testing.T) {
	domain := newTestDomain("DecKeyTest")
	sho := NewShoHmacSha256Ext("dec_key_test")
	kp, _ := DeriveKeyPair(sho, domain)

	dk := NewClientDecryptionKeyForFirstPoint(kp)
	if dk == nil {
		t.Fatal("NewClientDecryptionKeyForFirstPoint returned nil")
	}
}

func TestEndorsementCompressDecompress(t *testing.T) {
	p := NewShoSha256Ext("compress_test").MustGetPoint()
	e := &Endorsement{R: p}

	compressed := e.Compress()
	if len(compressed.R) != 32 {
		t.Fatalf("compressed endorsement should be 32 bytes, got %d", len(compressed.R))
	}

	decompressed, err := compressed.Decompress()
	if err != nil {
		t.Fatalf("Decompress: %v", err)
	}
	if decompressed.R.Equal(p) != 1 {
		t.Error("round-trip compress/decompress failed")
	}
}

func TestCompressedEndorsementDecompressInvalid(t *testing.T) {
	invalid := &CompressedEndorsement{R: make([]byte, 32)}
	for i := range invalid.R {
		invalid.R[i] = 0xFF
	}
	_, err := invalid.Decompress()
	if err != ErrVerification {
		t.Errorf("expected ErrVerification, got %v", err)
	}
}

func TestEndorsementReceiveMismatchedCounts(t *testing.T) {
	response := &EndorsementResponse{
		R:     [][]byte{make([]byte, 32)},
		Proof: make([]byte, 64),
	}
	points := []*ristretto255.Element{
		ristretto255.NewGeneratorElement(),
		ristretto255.NewGeneratorElement(),
	}
	pk := &ServerDerivedPublicKey{PKPrime: ristretto255.NewGeneratorElement()}
	_, err := response.Receive(points, pk)
	if err != ErrVerification {
		t.Errorf("expected ErrVerification for mismatched counts, got %v", err)
	}
}

func TestEndorsementReceiveWrongProofLength(t *testing.T) {
	response := &EndorsementResponse{
		R:     [][]byte{make([]byte, 32), make([]byte, 32)},
		Proof: make([]byte, 10),
	}
	points := []*ristretto255.Element{
		ristretto255.NewGeneratorElement(),
		ristretto255.NewGeneratorElement(),
	}
	pk := &ServerDerivedPublicKey{PKPrime: ristretto255.NewGeneratorElement()}
	_, err := response.Receive(points, pk)
	if err == nil {
		t.Fatal("expected error for wrong proof length")
	}
}

func TestIssueEndorsementsEmpty(t *testing.T) {
	sho := NewShoHmacSha256Ext("empty_endorse")
	sk := sho.MustGetScalar()
	dkp := &ServerDerivedKeyPair{
		skPrime: sk,
		Public:  &ServerDerivedPublicKey{PKPrime: ristretto255.NewGeneratorElement()},
	}
	var randomness [RandomnessLen]byte
	_, err := IssueEndorsements(nil, dkp, randomness)
	if err == nil {
		t.Fatal("expected error for empty hidden points")
	}
}

func TestServerRootKeyPairPublicKey(t *testing.T) {
	var randomness [RandomnessLen]byte
	for i := range randomness {
		randomness[i] = 0x99
	}
	rkp, err := GenerateServerRootKeyPair(randomness)
	if err != nil {
		t.Fatalf("GenerateServerRootKeyPair: %v", err)
	}
	pk := rkp.PublicKey()
	if pk == nil {
		t.Fatal("PublicKey returned nil")
	}
	if pk.PK == nil {
		t.Fatal("PK is nil")
	}
}

func TestServerRootPublicKeyDeriveKey(t *testing.T) {
	var randomness [RandomnessLen]byte
	rkp, _ := GenerateServerRootKeyPair(randomness)
	tagSho := NewShoHmacSha256Ext("tag_derive")
	tagSho.AbsorbAndRatchet([]byte("some_tag"))

	dpk, err := rkp.PublicKey().DeriveKey(tagSho)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	if dpk == nil || dpk.PKPrime == nil {
		t.Fatal("derived public key is nil")
	}
}
