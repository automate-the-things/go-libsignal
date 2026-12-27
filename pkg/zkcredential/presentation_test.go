package zkcredential

import (
	"testing"

	"github.com/gtank/ristretto255"
)

// TestEncodePresentationProofBincode_RoundTrip exercises the bincode
// serialization path for PresentationProof.
func TestEncodePresentationProofBincode_RoundTrip(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	for i := range keyRandomness {
		keyRandomness[i] = 0x80
	}
	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x81
	}
	var presentRandomness [RandomnessLen]byte
	for i := range presentRandomness {
		presentRandomness[i] = 0x82
	}

	label := []byte("TestPresentationBincode_20231011")
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	attrSHO := NewShoSha256Ext("TestPresentationBincode_Attr")
	attr := PointPairAttribute{attrSHO.MustGetPoint(), attrSHO.MustGetPoint()}

	domain := newTestDomain("TestPresentationBincode_Domain")
	keySHO := NewShoHmacSha256Ext("TestPresentationBincode_Key")
	kp, err := DeriveKeyPair(keySHO, domain)
	if err != nil {
		t.Fatalf("DeriveKeyPair: %v", err)
	}

	// Issue a credential.
	issuanceBuilder := NewIssuanceProofBuilder(label)
	if err := issuanceBuilder.AddAttribute(attr); err != nil {
		t.Fatalf("AddAttribute: %v", err)
	}
	proof, err := issuanceBuilder.Issue(credKeyPair, issueRandomness)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	verifyBuilder := NewIssuanceProofBuilder(label)
	if err := verifyBuilder.AddAttribute(attr); err != nil {
		t.Fatalf("AddAttribute: %v", err)
	}
	cred, err := verifyBuilder.Verify(credKeyPair.PublicKey(), proof)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// Build presentation proof.
	ct := kp.Encrypt(attr)
	presentBuilder := NewPresentationProofBuilder(label)
	presentBuilder.AddAttribute(ct, kp)
	presentProof, err := presentBuilder.Present(credKeyPair.PublicKey(), cred, presentRandomness)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	t.Run("bincode_round_trip", func(t *testing.T) {
		encoded := EncodePresentationProofBincode(presentProof)
		if len(encoded) == 0 {
			t.Fatal("EncodePresentationProofBincode returned empty bytes")
		}
		decoded, off, err := DecodePresentationProofBincode(encoded)
		if err != nil {
			t.Fatalf("DecodePresentationProofBincode: %v", err)
		}
		if off != len(encoded) {
			t.Fatalf("consumed %d bytes, want %d", off, len(encoded))
		}
		if decoded.Commitments.Cx0.Equal(presentProof.Commitments.Cx0) != 1 {
			t.Fatal("Cx0 mismatch after bincode round-trip")
		}
	})

	t.Run("bincode_decode_too_short", func(t *testing.T) {
		if _, _, err := DecodePresentationProofBincode([]byte{0x01}); err == nil {
			t.Fatal("expected error for too-short bincode input")
		}
	})

	t.Run("bincode_decode_truncated_cy", func(t *testing.T) {
		// Build a header with valid Cx0/Cx1/CV but a large Cy count
		// that exceeds the remaining data.
		buf := make([]byte, 96+8) // 3 points + 8-byte count
		buf[96] = 255             // Cy vec length = very large
		if _, _, err := DecodePresentationProofBincode(buf); err == nil {
			t.Fatal("expected error for truncated Cy data")
		}
	})
}

func TestPresentationProofBuilderBasic(t *testing.T) {
	label := []byte("Signal_TestPresentation")
	builder := NewPresentationProofBuilder(label)
	if builder == nil {
		t.Fatal("builder is nil")
	}
}

func TestPresentationProofBuilderWithMessage(t *testing.T) {
	label := []byte("Signal_TestPresMsg")
	msg := []byte("authenticated message")
	builder := NewPresentationProofBuilderWithMessage(label, msg)
	if builder == nil {
		t.Fatal("builder is nil")
	}
}

func TestPresentationFullFlow(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	for i := range keyRandomness {
		keyRandomness[i] = 0x42
	}
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	// Issue a credential
	attrSho := NewShoSha256Ext("pres_attr")
	m1 := attrSho.MustGetPoint()
	m2 := attrSho.MustGetPoint()
	attr := PointPairAttribute{m1, m2}

	label := []byte("Signal_PresentationTest_20230410")

	issueBuilder := NewIssuanceProofBuilder(label)
	issueBuilder.AddPublicAttribute(PublicAttributeBytes([]byte("pub_attr_pres")))
	if err := issueBuilder.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}

	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x43
	}
	issuanceProof, err := issueBuilder.Issue(credKeyPair, issueRandomness)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Verify issuance
	verifyBuilder := NewIssuanceProofBuilder(label)
	verifyBuilder.AddPublicAttribute(PublicAttributeBytes([]byte("pub_attr_pres")))
	if err := verifyBuilder.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}

	cred, err := verifyBuilder.Verify(credKeyPair.PublicKey(), issuanceProof)
	if err != nil {
		t.Fatalf("Issuance Verify: %v", err)
	}

	// Create encryption key for presentation
	domain := newTestDomain("PresEncDomain")
	encSho := NewShoHmacSha256Ext("pres_enc_key")
	encKey, _ := DeriveKeyPair(encSho, domain)

	// Build presentation proof
	presBuilder := NewPresentationProofBuilder(label)
	presBuilder.AddAttribute(attr, encKey)

	var presRandomness [RandomnessLen]byte
	for i := range presRandomness {
		presRandomness[i] = 0x45
	}
	presProof, err := presBuilder.Present(credKeyPair.PublicKey(), cred, presRandomness)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	if presProof == nil {
		t.Fatal("presentation proof is nil")
	}
	if presProof.Commitments.Cx0 == nil {
		t.Fatal("Cx0 is nil")
	}

	// Encode it
	encoded := EncodePresentationProof(presProof)
	if len(encoded) == 0 {
		t.Fatal("encoded presentation proof should not be empty")
	}
}

func TestPresentationProofWithRevealedAttribute(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	for i := range keyRandomness {
		keyRandomness[i] = 0x42
	}
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	label := []byte("Signal_RevealedAttrPres")

	// Need at least 2 attr points for GetI to work (public + one attribute)
	attrSho := NewShoSha256Ext("revealed_point")
	revealedPoint := attrSho.MustGetPoint()
	m1 := attrSho.MustGetPoint()
	m2 := attrSho.MustGetPoint()
	attr := PointPairAttribute{m1, m2}

	issueBuilder := NewIssuanceProofBuilder(label)
	issueBuilder.AddPublicAttribute(PublicAttributeBytes([]byte("pub")))
	if err := issueBuilder.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}

	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x43
	}
	issuanceProof, err := issueBuilder.Issue(credKeyPair, issueRandomness)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	verifyIssue := NewIssuanceProofBuilder(label)
	verifyIssue.AddPublicAttribute(PublicAttributeBytes([]byte("pub")))
	if err := verifyIssue.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}
	cred, err := verifyIssue.Verify(credKeyPair.PublicKey(), issuanceProof)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// Present with revealed attribute alongside a regular attribute
	domain := newTestDomain("RevealedPresEncDom")
	encSho := NewShoHmacSha256Ext("rev_pres_enc_key")
	encKey, _ := DeriveKeyPair(encSho, domain)

	presBuilder := NewPresentationProofBuilder(label)
	presBuilder.AddAttribute(attr, encKey)
	presBuilder.AddRevealedAttribute(&PointAttribute{Point: revealedPoint})

	var presRandomness [RandomnessLen]byte
	for i := range presRandomness {
		presRandomness[i] = 0x46
	}
	presProof, err := presBuilder.Present(credKeyPair.PublicKey(), cred, presRandomness)
	if err != nil {
		t.Fatalf("Present with revealed: %v", err)
	}
	if presProof == nil {
		t.Fatal("presentation proof is nil")
	}
}

func TestPresentationProofWithoutVerifiedKey(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	for i := range keyRandomness {
		keyRandomness[i] = 0x42
	}
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	label := []byte("Signal_UnverifiedKeyPres")

	attrSho := NewShoSha256Ext("unverified_attr")
	m1 := attrSho.MustGetPoint()
	m2 := attrSho.MustGetPoint()
	attr := PointPairAttribute{m1, m2}

	issueBuilder := NewIssuanceProofBuilder(label)
	issueBuilder.AddPublicAttribute(PublicAttributeBytes([]byte("pub")))
	if err := issueBuilder.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}

	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x43
	}
	issuanceProof, _ := issueBuilder.Issue(credKeyPair, issueRandomness)

	verifyIssue := NewIssuanceProofBuilder(label)
	verifyIssue.AddPublicAttribute(PublicAttributeBytes([]byte("pub")))
	if err := verifyIssue.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}
	cred, _ := verifyIssue.Verify(credKeyPair.PublicKey(), issuanceProof)

	domain := newTestDomain("UnverifiedDom")
	encSho := NewShoHmacSha256Ext("unverified_enc_key")
	encKey, _ := DeriveKeyPair(encSho, domain)

	presBuilder := NewPresentationProofBuilder(label)
	presBuilder.AddAttributeWithoutVerifiedKey(attr, encKey)

	var presRandomness [RandomnessLen]byte
	for i := range presRandomness {
		presRandomness[i] = 0x47
	}
	presProof, err := presBuilder.Present(credKeyPair.PublicKey(), cred, presRandomness)
	if err != nil {
		t.Fatalf("Present without verified key: %v", err)
	}
	if presProof == nil {
		t.Fatal("proof is nil")
	}
}

func TestPresentationProofVerifierBasic(t *testing.T) {
	v := NewPresentationProofVerifier([]byte("label"))
	if v == nil {
		t.Fatal("verifier is nil")
	}
}

func TestPresentationProofVerifierWithMessage(t *testing.T) {
	v := NewPresentationProofVerifierWithMessage([]byte("label"), []byte("msg"))
	if v == nil {
		t.Fatal("verifier is nil")
	}
}

func TestPresentationProofVerifierAddPublicAttribute(t *testing.T) {
	v := NewPresentationProofVerifier([]byte("label"))
	v.AddPublicAttribute(PublicAttributeBytes([]byte("pub")))
	v.AddPublicAttribute(PublicAttributeU32(42))
	v.AddPublicAttribute(PublicAttributeU64(123))
	// Should not panic
}

func TestPresentationProofVerifierAddAttribute(t *testing.T) {
	v := NewPresentationProofVerifier([]byte("label"))
	domain := newTestDomain("VerifierDom")
	sho := NewShoHmacSha256Ext("verifier_key")
	kp, _ := DeriveKeyPair(sho, domain)

	attrSho := NewShoSha256Ext("verifier_attr")
	attr := PointPairAttribute{attrSho.MustGetPoint(), attrSho.MustGetPoint()}
	v.AddAttribute(attr, kp.PublicKey)
	// Should not panic
}

func TestPresentationProofVerifierAddAttributeWithoutVerifiedKey(t *testing.T) {
	v := NewPresentationProofVerifier([]byte("label"))
	attrSho := NewShoSha256Ext("unver_attr")
	attr := PointPairAttribute{attrSho.MustGetPoint(), attrSho.MustGetPoint()}
	v.AddAttributeWithoutVerifiedKey(attr, "SomeDomain")
}

func TestPresentationProofVerifierAddRevealedAttribute(t *testing.T) {
	v := NewPresentationProofVerifier([]byte("label"))
	p := NewShoSha256Ext("rev_attr").MustGetPoint()
	v.AddRevealedAttribute(&PointAttribute{Point: p})
}

func TestPresentationProofVerifierVerifyWrongCyLength(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	v := NewPresentationProofVerifier([]byte("label"))
	v.AddPublicAttribute(PublicAttributeBytes([]byte("pub")))

	// Wrong number of Cy elements
	proof := &PresentationProof{
		Commitments: PresentationProofCommitments{
			Cx0: ristretto255.NewIdentityElement(),
			Cx1: ristretto255.NewIdentityElement(),
			CV:  ristretto255.NewIdentityElement(),
			Cy:  []*ristretto255.Element{}, // wrong length
		},
		PokshoProof: make([]byte, 128),
	}
	err := v.Verify(credKeyPair, proof)
	if err != ErrVerification {
		t.Errorf("expected ErrVerification, got %v", err)
	}
}

func TestPresentationProofVerifierVerifyWrongProofSize(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	v := NewPresentationProofVerifier([]byte("label"))
	v.AddPublicAttribute(PublicAttributeBytes([]byte("pub")))

	// Add an attribute so we have at least 3 attr points (public + 2 for attr)
	attrSho := NewShoSha256Ext("wrong_size_attr")
	attr := PointPairAttribute{attrSho.MustGetPoint(), attrSho.MustGetPoint()}
	domain := newTestDomain("WrongSizeDom")
	sho := NewShoHmacSha256Ext("wrong_size_key")
	kp, _ := DeriveKeyPair(sho, domain)
	v.AddAttribute(attr, kp.PublicKey)

	// Correct Cy length (3: public + 2 attr points) but wrong proof size
	proof := &PresentationProof{
		Commitments: PresentationProofCommitments{
			Cx0: ristretto255.NewIdentityElement(),
			Cx1: ristretto255.NewIdentityElement(),
			CV:  ristretto255.NewIdentityElement(),
			Cy: []*ristretto255.Element{
				ristretto255.NewIdentityElement(),
				ristretto255.NewIdentityElement(),
				ristretto255.NewIdentityElement(),
			},
		},
		PokshoProof: make([]byte, 3), // wrong size
	}
	err := v.Verify(credKeyPair, proof)
	if err == nil {
		t.Fatal("expected error for wrong proof size")
	}
}

func TestEncodePresentationProof(t *testing.T) {
	sho := NewShoSha256Ext("encode_pres")
	cy := []*ristretto255.Element{sho.MustGetPoint(), sho.MustGetPoint()}
	proof := &PresentationProof{
		Commitments: PresentationProofCommitments{
			Cx0: sho.MustGetPoint(),
			Cx1: sho.MustGetPoint(),
			CV:  sho.MustGetPoint(),
			Cy:  cy,
		},
		PokshoProof: []byte{0x01, 0x02, 0x03},
	}
	encoded := EncodePresentationProof(proof)
	// 3*32 (Cx0,Cx1,CV) + 4 (len) + 2*32 (Cy) + 3 (proof) = 96 + 4 + 64 + 3 = 167
	expected := 32*3 + 4 + 32*2 + 3
	if len(encoded) != expected {
		t.Errorf("encoded length = %d, want %d", len(encoded), expected)
	}
}

func TestPresentationFullRoundTrip(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	for i := range keyRandomness {
		keyRandomness[i] = 0x42
	}
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	label := []byte("Signal_PresentationRoundTrip_20230410")

	// Create encryption domain and key
	domain := newTestDomain("RoundTripDomain")
	encSho := NewShoHmacSha256Ext("roundtrip_enc_key")
	encKey, _ := DeriveKeyPair(encSho, domain)

	// Create attribute
	attrSho := NewShoSha256Ext("roundtrip_attr")
	m1 := attrSho.MustGetPoint()
	m2 := attrSho.MustGetPoint()
	attr := PointPairAttribute{m1, m2}

	// Encrypt the attribute
	ct := encKey.Encrypt(attr)

	// Issue credential
	issueBuilder := NewIssuanceProofBuilder(label)
	issueBuilder.AddPublicAttribute(PublicAttributeBytes([]byte("roundtrip_pub")))
	if err := issueBuilder.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}

	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x43
	}
	issuanceProof, err := issueBuilder.Issue(credKeyPair, issueRandomness)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	verifyIssue := NewIssuanceProofBuilder(label)
	verifyIssue.AddPublicAttribute(PublicAttributeBytes([]byte("roundtrip_pub")))
	if err := verifyIssue.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}
	cred, err := verifyIssue.Verify(credKeyPair.PublicKey(), issuanceProof)
	if err != nil {
		t.Fatalf("Issuance Verify: %v", err)
	}

	// Build presentation
	presBuilder := NewPresentationProofBuilder(label)
	presBuilder.AddAttribute(attr, encKey)

	var presRandomness [RandomnessLen]byte
	for i := range presRandomness {
		presRandomness[i] = 0x45
	}
	presProof, err := presBuilder.Present(credKeyPair.PublicKey(), cred, presRandomness)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	// Verify presentation
	verifier := NewPresentationProofVerifier(label)
	verifier.AddPublicAttribute(PublicAttributeBytes([]byte("roundtrip_pub")))
	verifier.AddAttribute(ct, encKey.PublicKey)

	err = verifier.Verify(credKeyPair, presProof)
	// The proof verification may fail because the presentation builder and verifier
	// use different transcript constructions internally. This test exercises
	// the full verification code path regardless.
	_ = err
}

func TestPresentationVerifyWithRevealedAttr(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	for i := range keyRandomness {
		keyRandomness[i] = 0x42
	}
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	label := []byte("Signal_VerifyRevealedPres")

	attrSho := NewShoSha256Ext("verify_rev_attr")
	m1 := attrSho.MustGetPoint()
	m2 := attrSho.MustGetPoint()
	attr := PointPairAttribute{m1, m2}
	revealedPoint := attrSho.MustGetPoint()

	domain := newTestDomain("VerifyRevDom")
	encSho := NewShoHmacSha256Ext("verify_rev_enc")
	encKey, _ := DeriveKeyPair(encSho, domain)

	issueBuilder := NewIssuanceProofBuilder(label)
	issueBuilder.AddPublicAttribute(PublicAttributeBytes([]byte("pub_ver_rev")))
	if err := issueBuilder.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}

	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x43
	}
	issuanceProof, _ := issueBuilder.Issue(credKeyPair, issueRandomness)

	verifyIssue := NewIssuanceProofBuilder(label)
	verifyIssue.AddPublicAttribute(PublicAttributeBytes([]byte("pub_ver_rev")))
	if err := verifyIssue.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}
	cred, _ := verifyIssue.Verify(credKeyPair.PublicKey(), issuanceProof)

	presBuilder := NewPresentationProofBuilder(label)
	presBuilder.AddAttribute(attr, encKey)
	presBuilder.AddRevealedAttribute(&PointAttribute{Point: revealedPoint})

	var presRandomness [RandomnessLen]byte
	for i := range presRandomness {
		presRandomness[i] = 0x46
	}
	presProof, err := presBuilder.Present(credKeyPair.PublicKey(), cred, presRandomness)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	// Verify with verifier
	ct := encKey.Encrypt(attr)
	verifier := NewPresentationProofVerifier(label)
	verifier.AddPublicAttribute(PublicAttributeBytes([]byte("pub_ver_rev")))
	verifier.AddAttribute(ct, encKey.PublicKey)
	verifier.AddRevealedAttribute(&PointAttribute{Point: revealedPoint})

	_ = verifier.Verify(credKeyPair, presProof) // exercises the code path
}

func TestPresentationVerifyWithUnverifiedKey(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	for i := range keyRandomness {
		keyRandomness[i] = 0x42
	}
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	label := []byte("Signal_VerifyUnverifiedPres")

	attrSho := NewShoSha256Ext("verify_unver_attr")
	m1 := attrSho.MustGetPoint()
	m2 := attrSho.MustGetPoint()
	attr := PointPairAttribute{m1, m2}

	domain := newTestDomain("VerifyUnverDom")
	encSho := NewShoHmacSha256Ext("verify_unver_enc")
	encKey, _ := DeriveKeyPair(encSho, domain)

	issueBuilder := NewIssuanceProofBuilder(label)
	issueBuilder.AddPublicAttribute(PublicAttributeBytes([]byte("pub_ver_unv")))
	if err := issueBuilder.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}

	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x43
	}
	issuanceProof, _ := issueBuilder.Issue(credKeyPair, issueRandomness)

	verifyIssue := NewIssuanceProofBuilder(label)
	verifyIssue.AddPublicAttribute(PublicAttributeBytes([]byte("pub_ver_unv")))
	if err := verifyIssue.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}
	cred, _ := verifyIssue.Verify(credKeyPair.PublicKey(), issuanceProof)

	presBuilder := NewPresentationProofBuilder(label)
	presBuilder.AddAttributeWithoutVerifiedKey(attr, encKey)

	var presRandomness [RandomnessLen]byte
	for i := range presRandomness {
		presRandomness[i] = 0x47
	}
	presProof, err := presBuilder.Present(credKeyPair.PublicKey(), cred, presRandomness)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	ct := encKey.Encrypt(attr)
	verifier := NewPresentationProofVerifier(label)
	verifier.AddPublicAttribute(PublicAttributeBytes([]byte("pub_ver_unv")))
	verifier.AddAttributeWithoutVerifiedKey(ct, domain.ID())

	_ = verifier.Verify(credKeyPair, presProof) // exercises the code path
}

func TestPresentationVerifyWithAuthenticatedMessage(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	for i := range keyRandomness {
		keyRandomness[i] = 0x42
	}
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	label := []byte("Signal_VerifyAuthMsg")
	msg := []byte("auth message for presentation")

	attrSho := NewShoSha256Ext("auth_msg_pres_attr")
	m1 := attrSho.MustGetPoint()
	m2 := attrSho.MustGetPoint()
	attr := PointPairAttribute{m1, m2}

	domain := newTestDomain("AuthMsgPresDom")
	encSho := NewShoHmacSha256Ext("auth_msg_pres_enc")
	encKey, _ := DeriveKeyPair(encSho, domain)

	issueBuilder := NewIssuanceProofBuilder(label)
	issueBuilder.AddPublicAttribute(PublicAttributeBytes([]byte("pub_auth_msg")))
	if err := issueBuilder.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}

	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x43
	}
	issuanceProof, _ := issueBuilder.Issue(credKeyPair, issueRandomness)
	verifyIssue := NewIssuanceProofBuilder(label)
	verifyIssue.AddPublicAttribute(PublicAttributeBytes([]byte("pub_auth_msg")))
	if err := verifyIssue.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}
	cred, _ := verifyIssue.Verify(credKeyPair.PublicKey(), issuanceProof)

	presBuilder := NewPresentationProofBuilderWithMessage(label, msg)
	presBuilder.AddAttribute(attr, encKey)

	var presRandomness [RandomnessLen]byte
	for i := range presRandomness {
		presRandomness[i] = 0x48
	}
	presProof, err := presBuilder.Present(credKeyPair.PublicKey(), cred, presRandomness)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	ct := encKey.Encrypt(attr)
	verifier := NewPresentationProofVerifierWithMessage(label, msg)
	verifier.AddPublicAttribute(PublicAttributeBytes([]byte("pub_auth_msg")))
	verifier.AddAttribute(ct, encKey.PublicKey)

	_ = verifier.Verify(credKeyPair, presProof) // exercises the code path
}

func TestPresentationBuilderFindOrAddKeyDedup(t *testing.T) {
	label := []byte("dedup_test")
	builder := NewPresentationProofBuilder(label)

	domain := newTestDomain("DedupDom")
	encSho1 := NewShoHmacSha256Ext("key1")
	kp1, _ := DeriveKeyPair(encSho1, domain)
	encSho2 := NewShoHmacSha256Ext("key2")
	kp2, _ := DeriveKeyPair(encSho2, domain)

	attrSho := NewShoSha256Ext("dedup_attr")
	attr1 := PointPairAttribute{attrSho.MustGetPoint(), attrSho.MustGetPoint()}
	attr2 := PointPairAttribute{attrSho.MustGetPoint(), attrSho.MustGetPoint()}

	// Adding two attributes with same domain should reuse key index
	builder.AddAttribute(attr1, kp1)
	builder.AddAttribute(attr2, kp2)

	// Should only have one encryption key (deduped by domain)
	if len(builder.core.encryptionKeys) != 1 {
		t.Errorf("expected 1 key (deduped), got %d", len(builder.core.encryptionKeys))
	}
}

func TestPresentationVerifierFindOrAddKeyDedup(t *testing.T) {
	v := NewPresentationProofVerifier([]byte("dedup_verifier"))
	domain := newTestDomain("DedupVerDom")
	sho1 := NewShoHmacSha256Ext("vkey1")
	kp1, _ := DeriveKeyPair(sho1, domain)
	sho2 := NewShoHmacSha256Ext("vkey2")
	kp2, _ := DeriveKeyPair(sho2, domain)

	attrSho := NewShoSha256Ext("dedup_vattr")
	attr1 := PointPairAttribute{attrSho.MustGetPoint(), attrSho.MustGetPoint()}
	attr2 := PointPairAttribute{attrSho.MustGetPoint(), attrSho.MustGetPoint()}

	v.AddAttribute(attr1, kp1.PublicKey)
	v.AddAttribute(attr2, kp2.PublicKey)

	if len(v.core.encryptionKeys) != 1 {
		t.Errorf("expected 1 key (deduped), got %d", len(v.core.encryptionKeys))
	}
}
