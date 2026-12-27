package zkgroup

import (
	"testing"

	"github.com/jeremyhahn/go-libsignal/pkg/zkcredential"
)

// TestToStructurallyValidV1PresentationBytes verifies that the method produces
// a non-empty byte slice of the expected length (713 bytes) and that the first
// byte is the V1 version byte.
func TestToStructurallyValidV1PresentationBytes(t *testing.T) {
	// Build a minimal AnyProfileKeyCredentialPresentation with a V3 presentation
	// that has real UID and profile key ciphertexts.
	domain := UIDEncryptionDomain{}
	sho := zkcredential.NewShoHmacSha256Ext("test_struct_v1")
	kp, err := zkcredential.DeriveKeyPair(sho, domain)
	if err != nil {
		t.Fatalf("DeriveKeyPair: %v", err)
	}

	uuid := [UUIDLen]byte{5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}
	uid := NewUIDStructFromServiceID(NewACI(uuid))
	uidCT := &UUIDCiphertext{Ciphertext: kp.Encrypt(uid)}

	pkDomain := ProfileKeyEncryptionDomain{}
	pkSho := zkcredential.NewShoHmacSha256Ext("test_pk_struct_v1")
	pkKP, err := zkcredential.DeriveKeyPair(pkSho, pkDomain)
	if err != nil {
		t.Fatalf("DeriveKeyPair for profile key: %v", err)
	}

	var pkBytes ProfileKeyBytes
	for i := range pkBytes {
		pkBytes[i] = byte(i + 10)
	}
	pkStruct := NewProfileKeyStruct(pkBytes, uuid)
	pkCT := &ProfileKeyCiphertext{Ciphertext: pkKP.Encrypt(pkStruct)}

	// Build a V3 presentation so GetUUIDCiphertext and GetProfileKeyCiphertext work.
	expiry := NewTimestamp(86400)
	v3pres := &ExpiringProfileKeyCredentialPresentation{
		UIDEncCiphertext:         uidCT,
		ProfileKeyEncCiphertext:  pkCT,
		CredentialExpirationTime: expiry,
	}
	any := &AnyProfileKeyCredentialPresentation{
		Version: PresentationVersion3,
		V3:      v3pres,
	}

	out := any.ToStructurallyValidV1PresentationBytes()
	if len(out) == 0 {
		t.Fatal("ToStructurallyValidV1PresentationBytes returned empty slice")
	}
	// Expected length: 1 + 8*32 + 8 + 320 + 64 + 64 = 713
	const wantLen = 713
	if len(out) != wantLen {
		t.Errorf("len(out) = %d, want %d", len(out), wantLen)
	}
	if out[0] != PresentationVersion1 {
		t.Errorf("out[0] = %d, want PresentationVersion1 (%d)", out[0], PresentationVersion1)
	}
}
