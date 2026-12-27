package zkcredential

import (
	"testing"

	"github.com/gtank/ristretto255"
)

// TestIssuanceProofBuilder_VerifyIsRepeatable checks that one builder can
// issue and verify more than once.
func TestIssuanceProofBuilder_VerifyIsRepeatable(t *testing.T) {
	var keyRand, issueRand [RandomnessLen]byte
	keyRand[0], issueRand[0] = 1, 2
	kp := GenerateCredentialKeyPair(keyRand)
	points := NewShoSha256Ext("repeatable")
	b := NewIssuanceProofBuilder([]byte("repeatable"))
	if err := b.AddAttribute(PointPairAttribute{points.MustGetPoint(), points.MustGetPoint()}); err != nil {
		t.Fatalf("AddAttribute: %v", err)
	}
	proof, err := b.Issue(kp, issueRand)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := b.Verify(kp.PublicKey(), proof); err != nil {
			t.Errorf("Verify call %d: %v", i+1, err)
		}
	}
}

func TestEncodeIssuanceProof(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	for i := range keyRandomness {
		keyRandomness[i] = 0x42
	}
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	attrSho := NewShoSha256Ext("test_encode_issuance")
	m1 := attrSho.MustGetPoint()
	m2 := attrSho.MustGetPoint()
	attr := PointPairAttribute{m1, m2}

	label := []byte("Signal_TestEncodeIssuance")
	builder := NewIssuanceProofBuilder(label)
	builder.AddPublicAttribute(PublicAttributeBytes([]byte("pub1")))
	if err := builder.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}

	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x44
	}
	proof, err := builder.Issue(credKeyPair, issueRandomness)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	encoded := EncodeIssuanceProof(proof)
	if len(encoded) == 0 {
		t.Fatal("encoded issuance proof should not be empty")
	}
	// Should be credential (96) + proof bytes
	if len(encoded) < 96 {
		t.Errorf("encoded length %d is too short", len(encoded))
	}
}

func TestIssuanceProofVerifyWrongSize(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	for i := range keyRandomness {
		keyRandomness[i] = 0x42
	}
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)
	label := []byte("Signal_WrongSizeTest")
	verifier := NewIssuanceProofBuilder(label)
	verifier.AddPublicAttribute(PublicAttributeBytes([]byte("pub")))

	attrSho := NewShoSha256Ext("wrong_size_issuance")
	attr := PointPairAttribute{attrSho.MustGetPoint(), attrSho.MustGetPoint()}
	if err := verifier.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}

	proof := &IssuanceProof{
		Credential: &Credential{
			T: ristretto255.NewScalar(),
			U: ristretto255.NewIdentityElement(),
			V: ristretto255.NewIdentityElement(),
		},
		PokshoProof: []byte{1, 2, 3},
	}
	_, err := verifier.Verify(credKeyPair.PublicKey(), proof)
	if err == nil {
		t.Fatal("expected error for wrong proof size")
	}
}

func TestIssuanceAddAttributeTooMany(t *testing.T) {
	label := []byte("TooMany")
	builder := NewIssuanceProofBuilder(label)
	for i := 0; i < 4; i++ {
		sho := NewShoSha256Ext("attr")
		err := builder.AddAttribute(PointPairAttribute{sho.MustGetPoint(), sho.MustGetPoint()})
		if i < 3 && err != nil {
			t.Fatalf("AddAttribute %d: %v", i, err)
		}
		if i == 3 && err == nil {
			t.Fatal("expected error for too many attributes")
		}
	}
}

func TestIssuanceWithAuthenticatedMessage(t *testing.T) {
	var keyRandomness [RandomnessLen]byte
	for i := range keyRandomness {
		keyRandomness[i] = 0x42
	}
	credKeyPair := GenerateCredentialKeyPair(keyRandomness)

	label := []byte("Signal_AuthMsgTest")
	msg := []byte("authenticated payload")

	attrSho := NewShoSha256Ext("auth_msg_attr")
	m1 := attrSho.MustGetPoint()
	m2 := attrSho.MustGetPoint()
	attr := PointPairAttribute{m1, m2}

	builder := NewIssuanceProofBuilderWithMessage(label, msg)
	builder.AddPublicAttribute(PublicAttributeBytes([]byte("pub")))
	if err := builder.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}

	var issueRandomness [RandomnessLen]byte
	for i := range issueRandomness {
		issueRandomness[i] = 0x43
	}
	proof, err := builder.Issue(credKeyPair, issueRandomness)
	if err != nil {
		t.Fatalf("Issue with message: %v", err)
	}

	verifier := NewIssuanceProofBuilderWithMessage(label, msg)
	verifier.AddPublicAttribute(PublicAttributeBytes([]byte("pub")))
	if err := verifier.AddAttribute(attr); err != nil {
		t.Fatal(err)
	}

	cred, err := verifier.Verify(credKeyPair.PublicKey(), proof)
	if err != nil {
		t.Fatalf("Verify with message: %v", err)
	}
	if cred == nil {
		t.Fatal("credential is nil")
	}
}
