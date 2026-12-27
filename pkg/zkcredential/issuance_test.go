package zkcredential

import "testing"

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
