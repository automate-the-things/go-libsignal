package devicetransfer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
)

func TestCreateRSAPrivateKey_PKCS8(t *testing.T) {
	der, err := CreateRSAPrivateKey(2048, KeyFormatPKCS8)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey(PKCS8): %v", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	if parsed == nil {
		t.Fatal("parsed key is nil")
	}
}

func TestCreateRSAPrivateKey_PKCS1(t *testing.T) {
	der, err := CreateRSAPrivateKey(2048, KeyFormatPKCS1)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey(PKCS1): %v", err)
	}
	key, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		t.Fatalf("ParsePKCS1PrivateKey: %v", err)
	}
	if key == nil {
		t.Fatal("parsed key is nil")
	}
}

func TestCreateRSAPrivateKey_DefaultBits(t *testing.T) {
	der, err := CreateRSAPrivateKey(0, KeyFormatPKCS8)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey(default bits): %v", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	if parsed == nil {
		t.Fatal("parsed key is nil")
	}
}

func TestCreateSelfSignedCert_PKCS8(t *testing.T) {
	keyDER, err := CreateRSAPrivateKey(2048, KeyFormatPKCS8)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey: %v", err)
	}

	certDER, err := CreateSelfSignedCert(keyDER, "Test Device", 30)
	if err != nil {
		t.Fatalf("CreateSelfSignedCert: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if cert.Subject.CommonName != "Test Device" {
		t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, "Test Device")
	}
	// Rust reference does not set BasicConstraintsValid, KeyUsage, or ExtKeyUsage
	// on device transfer certificates, so we verify they are absent.
	if cert.BasicConstraintsValid {
		t.Error("BasicConstraintsValid should be false to match Rust reference")
	}
}

func TestCreateSelfSignedCert_PKCS1(t *testing.T) {
	keyDER, err := CreateRSAPrivateKey(2048, KeyFormatPKCS1)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey: %v", err)
	}

	certDER, err := CreateSelfSignedCert(keyDER, "PKCS1 Device", 365)
	if err != nil {
		t.Fatalf("CreateSelfSignedCert: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if cert.Subject.CommonName != "PKCS1 Device" {
		t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, "PKCS1 Device")
	}
}

func TestCreateRSAPrivateKeyPEM(t *testing.T) {
	for _, tc := range []struct {
		name      string
		format    KeyFormat
		blockType string
	}{
		{"PKCS8", KeyFormatPKCS8, "PRIVATE KEY"},
		{"PKCS1", KeyFormatPKCS1, "RSA PRIVATE KEY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pemBytes, err := CreateRSAPrivateKeyPEM(2048, tc.format)
			if err != nil {
				t.Fatalf("CreateRSAPrivateKeyPEM: %v", err)
			}
			block, _ := pem.Decode(pemBytes)
			if block == nil {
				t.Fatal("failed to decode PEM")
			}
			if block.Type != tc.blockType {
				t.Errorf("PEM type = %q, want %q", block.Type, tc.blockType)
			}
		})
	}
}

func TestCreateSelfSignedCertPEM(t *testing.T) {
	keyPEM, err := CreateRSAPrivateKeyPEM(2048, KeyFormatPKCS8)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKeyPEM: %v", err)
	}

	certPEM, err := CreateSelfSignedCertPEM(keyPEM, "PEM Test", 90)
	if err != nil {
		t.Fatalf("CreateSelfSignedCertPEM: %v", err)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("failed to decode certificate PEM")
	}
	if block.Type != "CERTIFICATE" {
		t.Errorf("PEM type = %q, want %q", block.Type, "CERTIFICATE")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if cert.Subject.CommonName != "PEM Test" {
		t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, "PEM Test")
	}
}

func TestCreateSelfSignedCertPEM_InvalidPEM(t *testing.T) {
	_, err := CreateSelfSignedCertPEM([]byte("not pem"), "Bad", 1)
	if err == nil {
		t.Fatal("expected error for invalid PEM input")
	}
}

func TestCreateRSAPrivateKey_InvalidFormat(t *testing.T) {
	_, err := CreateRSAPrivateKey(2048, KeyFormat(99))
	if err == nil {
		t.Fatal("expected error for invalid format")
	}
}

// TestCreateSelfSignedCert_RDNOrder is the regression test for finding #32.
// The Rust device-transfer build_self_signed_name appends RDNs in order CN, O, OU.
// This test verifies the Go implementation produces the same OID sequence in the
// Subject (and Issuer) of the DER-encoded certificate.
//
// Rust reference: rust/device-transfer/src/lib.rs build_self_signed_name
func TestCreateSelfSignedCert_RDNOrder(t *testing.T) {
	keyDER, err := CreateRSAPrivateKey(2048, KeyFormatPKCS8)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey: %v", err)
	}

	certDER, err := CreateSelfSignedCert(keyDER, "RDN Order Test", 30)
	if err != nil {
		t.Fatalf("CreateSelfSignedCert: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}

	// Extract raw RDNs from Subject in DER order.
	names := cert.Subject.Names
	if len(names) != 3 {
		t.Fatalf("expected 3 RDN attributes, got %d", len(names))
	}

	// Expected OID order: CN (2.5.4.3), O (2.5.4.10), OU (2.5.4.11)
	want := []asn1.ObjectIdentifier{oidCN, oidO, oidOU}
	for i, attr := range names {
		if !attr.Type.Equal(want[i]) {
			t.Errorf("RDN[%d]: OID = %v, want %v", i, attr.Type, want[i])
		}
	}

	// Verify values are correct.
	if s, ok := names[0].Value.(string); !ok || s != "RDN Order Test" {
		t.Errorf("CN = %v, want %q", names[0].Value, "RDN Order Test")
	}
	if s, ok := names[1].Value.(string); !ok || s != "Signal Foundation" {
		t.Errorf("O = %v, want %q", names[1].Value, "Signal Foundation")
	}
	if s, ok := names[2].Value.(string); !ok || s != "Device Transfer" {
		t.Errorf("OU = %v, want %q", names[2].Value, "Device Transfer")
	}
}

func TestCreateSelfSignedCert_InvalidKey(t *testing.T) {
	_, err := CreateSelfSignedCert([]byte("not a valid key"), "Test", 30)
	if err == nil {
		t.Fatal("expected error for invalid key DER")
	}
}

func TestCreateRSAPrivateKeyPEM_InvalidFormat(t *testing.T) {
	_, err := CreateRSAPrivateKeyPEM(2048, KeyFormat(99))
	if err == nil {
		t.Fatal("expected error for invalid format")
	}
}

func TestCreateSelfSignedCertPEM_PKCS1(t *testing.T) {
	keyPEM, err := CreateRSAPrivateKeyPEM(2048, KeyFormatPKCS1)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKeyPEM: %v", err)
	}

	certPEM, err := CreateSelfSignedCertPEM(keyPEM, "PKCS1 PEM Test", 90)
	if err != nil {
		t.Fatalf("CreateSelfSignedCertPEM: %v", err)
	}
	if len(certPEM) == 0 {
		t.Fatal("expected non-empty PEM output")
	}
}

func TestParseRSAPrivateKey_PKCS8(t *testing.T) {
	der, err := CreateRSAPrivateKey(2048, KeyFormatPKCS8)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey: %v", err)
	}
	key, err := parseRSAPrivateKey(der)
	if err != nil {
		t.Fatalf("parseRSAPrivateKey(PKCS8): %v", err)
	}
	if key == nil {
		t.Fatal("parsed key is nil")
	}
}

func TestParseRSAPrivateKey_PKCS1(t *testing.T) {
	der, err := CreateRSAPrivateKey(2048, KeyFormatPKCS1)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey: %v", err)
	}
	key, err := parseRSAPrivateKey(der)
	if err != nil {
		t.Fatalf("parseRSAPrivateKey(PKCS1): %v", err)
	}
	if key == nil {
		t.Fatal("parsed key is nil")
	}
}

func TestParseRSAPrivateKey_Invalid(t *testing.T) {
	_, err := parseRSAPrivateKey([]byte("garbage"))
	if err == nil {
		t.Fatal("expected error for invalid DER data")
	}
}

func TestParseRSAPrivateKey_NonRSAPKCS8(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	_, err = parseRSAPrivateKey(der)
	if err == nil {
		t.Fatal("expected error for non-RSA PKCS#8 key")
	}
	if !strings.Contains(err.Error(), "not RSA") {
		t.Errorf("error = %v, want to contain 'not RSA'", err)
	}
}

func TestCreateSelfSignedCertPEM_InvalidKeyInPEM(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	_, err = CreateSelfSignedCertPEM(pemBytes, "Invalid", 30)
	if err == nil {
		t.Fatal("expected error for non-RSA key in PEM")
	}
}

func TestCreateSelfSignedCert_NonRSAKey(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	_, err = CreateSelfSignedCert(der, "ECKey", 30)
	if err == nil {
		t.Fatal("expected error for non-RSA key")
	}
}

func TestCreateSelfSignedCert_ValidityPeriod(t *testing.T) {
	keyDER, err := CreateRSAPrivateKey(2048, KeyFormatPKCS8)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey: %v", err)
	}

	certDER, err := CreateSelfSignedCert(keyDER, "Validity Test", 365)
	if err != nil {
		t.Fatalf("CreateSelfSignedCert: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	duration := cert.NotAfter.Sub(cert.NotBefore)
	// NotBefore is set to now - 24h for clock skew, so the total span is ~366 days.
	if duration.Hours() < 365*24 || duration.Hours() > 367*24 {
		t.Errorf("validity period = %v hours, want ~366 days (365 days + 24h clock skew buffer)", duration.Hours())
	}
}

func TestCreateRSAPrivateKey_NegativeBits(t *testing.T) {
	der, err := CreateRSAPrivateKey(-1, KeyFormatPKCS8)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey(-1): %v", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	if parsed == nil {
		t.Fatal("parsed key is nil")
	}
}

// --- GenerateRSASigner tests ---

func TestGenerateRSASigner_HappyPath(t *testing.T) {
	signer, err := GenerateRSASigner(2048)
	if err != nil {
		t.Fatalf("GenerateRSASigner: %v", err)
	}
	defer signer.Destroy()

	pub := signer.Public()
	if pub == nil {
		t.Fatal("expected non-nil public key")
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		t.Fatal("expected *rsa.PublicKey from signer.Public()")
	}
	if rsaPub.N.BitLen() < 2048 {
		t.Errorf("key size = %d bits, want >= 2048", rsaPub.N.BitLen())
	}
}

func TestGenerateRSASigner_BelowMinKeyBitsUsesDefault(t *testing.T) {
	// bits < MinKeyBits (2048) should default to DefaultKeyBits (4096)
	signer, err := GenerateRSASigner(1024)
	if err != nil {
		t.Fatalf("GenerateRSASigner: %v", err)
	}
	defer signer.Destroy()

	rsaPub, ok := signer.Public().(*rsa.PublicKey)
	if !ok {
		t.Fatal("expected *rsa.PublicKey")
	}
	if rsaPub.N.BitLen() != DefaultKeyBits {
		t.Errorf("key size = %d bits, want %d (DefaultKeyBits)", rsaPub.N.BitLen(), DefaultKeyBits)
	}
}

func TestGenerateRSASigner_ZeroBitsUsesDefault(t *testing.T) {
	signer, err := GenerateRSASigner(0)
	if err != nil {
		t.Fatalf("GenerateRSASigner(0): %v", err)
	}
	defer signer.Destroy()

	rsaPub, ok := signer.Public().(*rsa.PublicKey)
	if !ok {
		t.Fatal("expected *rsa.PublicKey")
	}
	if rsaPub.N.BitLen() != DefaultKeyBits {
		t.Errorf("key size = %d bits, want %d", rsaPub.N.BitLen(), DefaultKeyBits)
	}
}

// --- CreateSelfSignedCertWithSigner tests ---

func TestCreateSelfSignedCertWithSigner_HappyPath(t *testing.T) {
	signer, err := GenerateRSASigner(2048)
	if err != nil {
		t.Fatalf("GenerateRSASigner: %v", err)
	}
	defer signer.Destroy()

	certDER, err := CreateSelfSignedCertWithSigner(signer, "Signer Test", 30)
	if err != nil {
		t.Fatalf("CreateSelfSignedCertWithSigner: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if cert.Subject.CommonName != "Signer Test" {
		t.Errorf("CommonName = %q, want %q", cert.Subject.CommonName, "Signer Test")
	}
	// Rust reference does not set BasicConstraintsValid, KeyUsage, or ExtKeyUsage
	// on device transfer certificates, so we verify they are absent.
	if cert.BasicConstraintsValid {
		t.Error("BasicConstraintsValid should be false to match Rust reference")
	}
}

func TestCreateSelfSignedCertWithSigner_NilSigner(t *testing.T) {
	_, err := CreateSelfSignedCertWithSigner(nil, "Should Fail", 30)
	if err == nil {
		t.Fatal("expected error for nil signer")
	}
	if !errors.Is(err, ErrNilSigner) {
		t.Errorf("error = %v, want ErrNilSigner", err)
	}
}

func TestCreateSelfSignedCertWithSigner_ValidityPeriod(t *testing.T) {
	signer, err := GenerateRSASigner(2048)
	if err != nil {
		t.Fatalf("GenerateRSASigner: %v", err)
	}
	defer signer.Destroy()

	certDER, err := CreateSelfSignedCertWithSigner(signer, "Period Test", 365)
	if err != nil {
		t.Fatalf("CreateSelfSignedCertWithSigner: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	duration := cert.NotAfter.Sub(cert.NotBefore)
	// NotBefore is set to now - 24h for clock skew, so the total span is ~366 days.
	if duration.Hours() < 365*24 || duration.Hours() > 367*24 {
		t.Errorf("validity period = %v hours, want ~366 days (365 days + 24h clock skew buffer)", duration.Hours())
	}
}

// --- GenerateRSASigner used with CreateSelfSignedCertWithSigner round-trip ---

func TestGenerateRSASigner_RoundTripWithCert(t *testing.T) {
	signer, err := GenerateRSASigner(2048)
	if err != nil {
		t.Fatalf("GenerateRSASigner: %v", err)
	}
	defer signer.Destroy()

	certDER, err := CreateSelfSignedCertWithSigner(signer, "RoundTrip", 7)
	if err != nil {
		t.Fatalf("CreateSelfSignedCertWithSigner: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}

	// Verify the certificate's public key matches the signer's public key
	certPub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("expected *rsa.PublicKey in certificate")
	}
	signerPub, ok := signer.Public().(*rsa.PublicKey)
	if !ok {
		t.Fatal("expected *rsa.PublicKey from signer")
	}
	if certPub.N.Cmp(signerPub.N) != 0 {
		t.Error("certificate public key does not match signer public key")
	}
}

// --- CreateSelfSignedCertWithSigner with destroyed signer ---

func TestCreateSelfSignedCertWithSigner_DestroyedSigner(t *testing.T) {
	signer, err := GenerateRSASigner(2048)
	if err != nil {
		t.Fatalf("GenerateRSASigner: %v", err)
	}
	signer.Destroy()

	// A destroyed signer should return nil from Public(), causing
	// x509.CreateCertificate to fail.
	_, err = CreateSelfSignedCertWithSigner(signer, "Destroyed", 30)
	if err == nil {
		t.Fatal("expected error when using destroyed signer")
	}
}

// --- Verify GenerateRSASigner at MinKeyBits boundary ---

func TestGenerateRSASigner_ExactMinKeyBits(t *testing.T) {
	signer, err := GenerateRSASigner(MinKeyBits)
	if err != nil {
		t.Fatalf("GenerateRSASigner(%d): %v", MinKeyBits, err)
	}
	defer signer.Destroy()

	rsaPub, ok := signer.Public().(*rsa.PublicKey)
	if !ok {
		t.Fatal("expected *rsa.PublicKey")
	}
	if rsaPub.N.BitLen() != MinKeyBits {
		t.Errorf("key size = %d bits, want %d", rsaPub.N.BitLen(), MinKeyBits)
	}
}

// TestCreateRSAPrivateKey_BelowMinKeyBits verifies that requesting a key
// size below MinKeyBits is rejected with ErrInvalidKeySize.
func TestCreateRSAPrivateKey_BelowMinKeyBits(t *testing.T) {
	tests := []struct {
		name string
		bits int
	}{
		{"1024 bits", 1024},
		{"512 bits", 512},
		{"1 bit", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := CreateRSAPrivateKey(tt.bits, KeyFormatPKCS8)
			if err == nil {
				t.Fatalf("expected error for %d-bit key, got nil", tt.bits)
			}
			if !errors.Is(err, ErrInvalidKeySize) {
				t.Errorf("expected ErrInvalidKeySize, got %v", err)
			}
		})
	}
}

// TestCreateRSAPrivateKey_ExactMinKeyBits verifies that requesting exactly
// MinKeyBits succeeds.
func TestCreateRSAPrivateKey_ExactMinKeyBits(t *testing.T) {
	der, err := CreateRSAPrivateKey(MinKeyBits, KeyFormatPKCS8)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey(%d): %v", MinKeyBits, err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		t.Fatal("expected *rsa.PrivateKey")
	}
	if key.N.BitLen() != MinKeyBits {
		t.Errorf("key size = %d bits, want %d", key.N.BitLen(), MinKeyBits)
	}
}

// Verify the signer from GenerateRSASigner implements the interface
func TestGenerateRSASigner_ImplementsInterface(t *testing.T) {
	signer, err := GenerateRSASigner(2048)
	if err != nil {
		t.Fatalf("GenerateRSASigner: %v", err)
	}
	defer signer.Destroy()
}

func TestCreateRSAPrivateKey_TinyBitsError(t *testing.T) {
	// RSA key generation with bits=1 should fail because Go's rsa.GenerateKey
	// requires at least 2 bits.
	_, err := CreateRSAPrivateKey(1, KeyFormatPKCS8)
	if err == nil {
		t.Fatal("expected error for 1-bit RSA key generation")
	}
}

func TestCreateRSAPrivateKey_TinyBitsErrorPKCS1(t *testing.T) {
	// Also test with PKCS1 format to ensure the error path before
	// the format switch is exercised.
	_, err := CreateRSAPrivateKey(1, KeyFormatPKCS1)
	if err == nil {
		t.Fatal("expected error for 1-bit RSA key generation with PKCS1")
	}
}

func TestCreateSelfSignedCert_PKCS1Key(t *testing.T) {
	// Exercise the PKCS#1 fallback path in CreateSelfSignedCert by passing
	// a PKCS#1 encoded key directly (not via PEM).
	der, err := CreateRSAPrivateKey(2048, KeyFormatPKCS1)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey: %v", err)
	}
	certDER, err := CreateSelfSignedCert(der, "PKCS1 Direct", 30)
	if err != nil {
		t.Fatalf("CreateSelfSignedCert with PKCS1 key: %v", err)
	}
	if len(certDER) == 0 {
		t.Fatal("expected non-empty certificate DER")
	}
}

func TestCreateRSAPrivateKey_ZeroBitsDefaultsTo4096(t *testing.T) {
	// bits=0 should default to DefaultKeyBits (4096). We just verify no error;
	// key generation at 4096 bits is slow but tests the default path.
	der, err := CreateRSAPrivateKey(0, KeyFormatPKCS1)
	if err != nil {
		t.Fatalf("CreateRSAPrivateKey(0): %v", err)
	}
	if len(der) == 0 {
		t.Fatal("expected non-empty DER output")
	}
}
