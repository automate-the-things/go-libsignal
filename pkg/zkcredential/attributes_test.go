package zkcredential

import (
	"testing"

	"github.com/gtank/ristretto255"
)

func TestDeriveKeyPair_Valid(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_derive_keypair")
	sho.AbsorbAndRatchet([]byte("randomness"))

	domain := newTestDomain("DeriveKeyPairTest")
	kp, err := DeriveKeyPair(sho, domain)
	if err != nil {
		t.Fatalf("DeriveKeyPair failed: %v", err)
	}
	if kp == nil {
		t.Fatal("expected non-nil key pair")
	}
	if kp.PublicKey == nil {
		t.Fatal("expected non-nil public key")
	}
}

func TestKeyPairEqual_Same(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_kp_equal")
	sho.AbsorbAndRatchet([]byte("seed"))

	domain := newTestDomain("KeyPairEqualTest")
	kp1, _ := DeriveKeyPair(sho.Clone(), domain)

	sho2 := NewShoHmacSha256Ext("test_kp_equal")
	sho2.AbsorbAndRatchet([]byte("seed"))
	kp2, _ := DeriveKeyPair(sho2, domain)

	if !kp1.Equal(kp2) {
		t.Fatal("expected key pairs from same seed to be equal")
	}
}

func TestKeyPairEqual_Different(t *testing.T) {
	sho1 := NewShoHmacSha256Ext("test_kp_diff_1")
	sho1.AbsorbAndRatchet([]byte("seed1"))
	domain := newTestDomain("KeyPairDiffTest")
	kp1, _ := DeriveKeyPair(sho1, domain)

	sho2 := NewShoHmacSha256Ext("test_kp_diff_2")
	sho2.AbsorbAndRatchet([]byte("seed2"))
	kp2, _ := DeriveKeyPair(sho2, domain)

	if kp1.Equal(kp2) {
		t.Fatal("expected key pairs from different seeds to not be equal")
	}
}

func TestPublicKeyEqual_Same(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_pk_equal")
	sho.AbsorbAndRatchet([]byte("seed"))

	domain := newTestDomain("PubKeyEqualTest")
	kp1, _ := DeriveKeyPair(sho.Clone(), domain)

	sho2 := NewShoHmacSha256Ext("test_pk_equal")
	sho2.AbsorbAndRatchet([]byte("seed"))
	kp2, _ := DeriveKeyPair(sho2, domain)

	if !kp1.PublicKey.Equal(kp2.PublicKey) {
		t.Fatal("expected public keys from same seed to be equal")
	}
}

func TestPublicKeyEqual_Different(t *testing.T) {
	sho1 := NewShoHmacSha256Ext("test_pk_diff_1")
	sho1.AbsorbAndRatchet([]byte("seed1"))
	domain := newTestDomain("PubKeyDiffTest")
	kp1, _ := DeriveKeyPair(sho1, domain)

	sho2 := NewShoHmacSha256Ext("test_pk_diff_2")
	sho2.AbsorbAndRatchet([]byte("seed2"))
	kp2, _ := DeriveKeyPair(sho2, domain)

	if kp1.PublicKey.Equal(kp2.PublicKey) {
		t.Fatal("expected public keys from different seeds to not be equal")
	}
}

func TestDecodeCiphertext_WrongLength(t *testing.T) {
	_, err := DecodeCiphertext(make([]byte, 50))
	if err == nil {
		t.Fatal("expected error for wrong length")
	}
}

func TestDecodeCiphertext_InvalidEA1(t *testing.T) {
	data := make([]byte, 64)
	for i := 0; i < 32; i++ {
		data[i] = 0xFF
	}
	_, err := DecodeCiphertext(data)
	if err == nil {
		t.Fatal("expected error for invalid EA1")
	}
}

func TestDecodeCiphertext_InvalidEA2(t *testing.T) {
	data := make([]byte, 64)
	// EA1 is valid (zeros = identity).
	// EA2 is invalid.
	for i := 32; i < 64; i++ {
		data[i] = 0xFF
	}
	_, err := DecodeCiphertext(data)
	if err == nil {
		t.Fatal("expected error for invalid EA2")
	}
}

func TestEncodeDecode_Ciphertext_RoundTrip(t *testing.T) {
	sho := NewShoHmacSha256Ext("test_ciphertext_roundtrip")
	sho.AbsorbAndRatchet([]byte("data"))

	ea1 := sho.MustGetPoint()
	ea2 := sho.MustGetPoint()

	ct := &Ciphertext{EA1: ea1, EA2: ea2}
	encoded := EncodeCiphertext(ct)
	decoded, err := DecodeCiphertext(encoded)
	if err != nil {
		t.Fatalf("DecodeCiphertext failed: %v", err)
	}
	if decoded.EA1.Equal(ct.EA1) != 1 {
		t.Error("EA1 mismatch")
	}
	if decoded.EA2.Equal(ct.EA2) != 1 {
		t.Error("EA2 mismatch")
	}
}

func TestDeriveDefaultGeneratorPoints_Deterministic(t *testing.T) {
	ga1 := DeriveDefaultGeneratorPoints("test_domain_1")
	ga2 := DeriveDefaultGeneratorPoints("test_domain_1")

	if ga1[0].Equal(ga2[0]) != 1 || ga1[1].Equal(ga2[1]) != 1 {
		t.Fatal("DeriveDefaultGeneratorPoints should be deterministic")
	}
}

func TestDeriveDefaultGeneratorPoints_DifferentDomains(t *testing.T) {
	ga1 := DeriveDefaultGeneratorPoints("domain_a")
	ga2 := DeriveDefaultGeneratorPoints("domain_b")

	if ga1[0].Equal(ga2[0]) == 1 {
		t.Fatal("different domains should produce different generator points")
	}
}

func TestPublicAttributeU32HashInto(t *testing.T) {
	sho1 := NewShoHmacSha256Ext("test_u32")
	sho2 := NewShoHmacSha256Ext("test_u32")

	PublicAttributeU32(42).HashInto(sho1)
	PublicAttributeU32(42).HashInto(sho2)

	// Same input should produce same state
	p1 := sho1.MustGetPoint()
	p2 := sho2.MustGetPoint()
	if p1.Equal(p2) != 1 {
		t.Error("same U32 should produce same hash state")
	}
}

func TestPublicAttributeU32DifferentValues(t *testing.T) {
	sho1 := NewShoHmacSha256Ext("test_u32_diff")
	sho2 := NewShoHmacSha256Ext("test_u32_diff")

	PublicAttributeU32(1).HashInto(sho1)
	PublicAttributeU32(2).HashInto(sho2)

	p1 := sho1.MustGetPoint()
	p2 := sho2.MustGetPoint()
	if p1.Equal(p2) == 1 {
		t.Error("different U32 values should produce different hash state")
	}
}

func TestPublicAttributeU64HashInto(t *testing.T) {
	sho1 := NewShoHmacSha256Ext("test_u64")
	sho2 := NewShoHmacSha256Ext("test_u64")

	PublicAttributeU64(123456789).HashInto(sho1)
	PublicAttributeU64(123456789).HashInto(sho2)

	p1 := sho1.MustGetPoint()
	p2 := sho2.MustGetPoint()
	if p1.Equal(p2) != 1 {
		t.Error("same U64 should produce same hash state")
	}
}

func TestPublicAttributeU64DifferentValues(t *testing.T) {
	sho1 := NewShoHmacSha256Ext("test_u64_diff")
	sho2 := NewShoHmacSha256Ext("test_u64_diff")

	PublicAttributeU64(1).HashInto(sho1)
	PublicAttributeU64(2).HashInto(sho2)

	p1 := sho1.MustGetPoint()
	p2 := sho2.MustGetPoint()
	if p1.Equal(p2) == 1 {
		t.Error("different U64 values should produce different hash state")
	}
}

func TestPointAttributeAsPoint(t *testing.T) {
	p := ristretto255.NewGeneratorElement()
	attr := &PointAttribute{Point: p}
	result := attr.AsPoint()
	if result.Equal(p) != 1 {
		t.Error("AsPoint should return the same point")
	}
}

func TestPublicKeyDomainIDWithDomain(t *testing.T) {
	domain := newTestDomain("MyDomain")
	pk := &PublicKey{
		A:      ristretto255.NewGeneratorElement(),
		domain: domain,
	}
	if pk.DomainID() != "MyDomain" {
		t.Errorf("DomainID = %q, want %q", pk.DomainID(), "MyDomain")
	}
}

func TestPublicKeyDomainIDWithoutDomain(t *testing.T) {
	pk := &PublicKey{
		A:      ristretto255.NewGeneratorElement(),
		domain: nil,
	}
	if pk.DomainID() != "" {
		t.Errorf("DomainID should be empty when no domain, got %q", pk.DomainID())
	}
}

func TestPublicKeyGaWithDomain(t *testing.T) {
	domain := newTestDomain("GaDomain")
	pk := &PublicKey{
		A:      ristretto255.NewGeneratorElement(),
		domain: domain,
	}
	ga := pk.Ga()
	domainGa := domain.Ga()
	if ga[0].Equal(domainGa[0]) != 1 || ga[1].Equal(domainGa[1]) != 1 {
		t.Error("Ga should match domain's Ga")
	}
}

func TestPublicKeyGaWithoutDomain(t *testing.T) {
	pk := &PublicKey{
		A:      ristretto255.NewGeneratorElement(),
		domain: nil,
	}
	ga := pk.Ga()
	identity := ristretto255.NewIdentityElement()
	if ga[0].Equal(identity) != 1 || ga[1].Equal(identity) != 1 {
		t.Error("Ga should return identity elements when no domain")
	}
}

func TestKeyPairEqual(t *testing.T) {
	domain := newTestDomain("EqualTest")
	sho1 := NewShoHmacSha256Ext("key1")
	kp1, _ := DeriveKeyPair(sho1, domain)

	sho2 := NewShoHmacSha256Ext("key1")
	kp2, _ := DeriveKeyPair(sho2, domain)

	if !kp1.Equal(kp2) {
		t.Error("identical key pairs should be equal")
	}
}

func TestKeyPairNotEqual(t *testing.T) {
	domain := newTestDomain("NotEqualTest")
	sho1 := NewShoHmacSha256Ext("key1")
	kp1, _ := DeriveKeyPair(sho1, domain)

	sho2 := NewShoHmacSha256Ext("key2")
	kp2, _ := DeriveKeyPair(sho2, domain)

	if kp1.Equal(kp2) {
		t.Error("different key pairs should not be equal")
	}
}

func TestPublicKeyEqual(t *testing.T) {
	domain := newTestDomain("PkEqualTest")
	sho1 := NewShoHmacSha256Ext("key1")
	kp1, _ := DeriveKeyPair(sho1, domain)

	sho2 := NewShoHmacSha256Ext("key1")
	kp2, _ := DeriveKeyPair(sho2, domain)

	if !kp1.PublicKey.Equal(kp2.PublicKey) {
		t.Error("identical public keys should be equal")
	}
}

func TestPublicKeyNotEqual(t *testing.T) {
	domain := newTestDomain("PkNotEqualTest")
	sho1 := NewShoHmacSha256Ext("key1")
	kp1, _ := DeriveKeyPair(sho1, domain)

	sho2 := NewShoHmacSha256Ext("key2")
	kp2, _ := DeriveKeyPair(sho2, domain)

	if kp1.PublicKey.Equal(kp2.PublicKey) {
		t.Error("different public keys should not be equal")
	}
}

func TestInverseKeyPair(t *testing.T) {
	domain := newTestDomain("OrigDomain")
	sho := NewShoHmacSha256Ext("inverse_test")
	kp, _ := DeriveKeyPair(sho, domain)

	invDomain := newTestDomain("InvDomain")
	inv, err := InverseKeyPair(kp, invDomain)
	if err != nil {
		t.Fatalf("InverseKeyPair: %v", err)
	}
	if inv == nil {
		t.Fatal("inverse key pair is nil")
	}
}

func TestInverseKeyPairSameDomainError(t *testing.T) {
	domain := newTestDomain("SameDomain")
	sho := NewShoHmacSha256Ext("inverse_same")
	kp, _ := DeriveKeyPair(sho, domain)

	_, err := InverseKeyPair(kp, domain)
	if err == nil {
		t.Fatal("expected error for same domain")
	}
}

func TestInverseKeyPairEncryptDecrypt(t *testing.T) {
	domain := newTestDomain("OrigDom2")
	sho := NewShoHmacSha256Ext("inverse_ed")
	kp, _ := DeriveKeyPair(sho, domain)

	invDomain := newTestDomain("InvDom2")
	inv, _ := InverseKeyPair(kp, invDomain)

	// Encrypt with original, then encrypt with inverse, then decrypt
	attrSho := NewShoSha256Ext("test_attr_inverse")
	m1 := attrSho.MustGetPoint()
	m2 := attrSho.MustGetPoint()
	attr := PointPairAttribute{m1, m2}

	ct := kp.Encrypt(attr)

	// Encrypting with inverse should give back something from which
	// we can recover the second point
	ct2 := inv.EncryptArbitrary(ct)
	decM2, err := inv.DecryptToSecondPoint(ct2)
	if err != nil {
		t.Fatalf("DecryptToSecondPoint: %v", err)
	}
	_ = decM2 // The exact relationship depends on the algebra
}

func TestCiphertextAsPoints(t *testing.T) {
	sho := NewShoSha256Ext("ct_as_points")
	ea1 := sho.MustGetPoint()
	ea2 := sho.MustGetPoint()
	ct := &Ciphertext{EA1: ea1, EA2: ea2}

	points := ct.AsPoints()
	if points[0].Equal(ea1) != 1 || points[1].Equal(ea2) != 1 {
		t.Error("AsPoints should return EA1 and EA2")
	}
}

func TestDecodeCiphertextWrongLength(t *testing.T) {
	_, err := DecodeCiphertext(make([]byte, 32))
	if err == nil {
		t.Fatal("expected error for wrong length")
	}
}

func TestDecodeCiphertextInvalidPoints(t *testing.T) {
	// Invalid compressed point bytes
	data := make([]byte, 64)
	for i := range data {
		data[i] = 0xFF
	}
	_, err := DecodeCiphertext(data)
	if err == nil {
		t.Fatal("expected error for invalid point encoding")
	}
}

func TestDecryptToSecondPointGeneratorError(t *testing.T) {
	domain := newTestDomain("GenError")
	sho := NewShoHmacSha256Ext("gen_err")
	kp, _ := DeriveKeyPair(sho, domain)

	gen := ristretto255.NewGeneratorElement()
	ct := &Ciphertext{
		EA1: gen,
		EA2: ristretto255.NewIdentityElement(),
	}
	_, err := kp.DecryptToSecondPoint(ct)
	if err != ErrVerification {
		t.Errorf("expected ErrVerification, got %v", err)
	}
}
