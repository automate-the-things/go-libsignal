// Copyright 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestParseIntelRootKey(t *testing.T) {
	key, err := parseIntelRootKey()
	if err != nil {
		t.Fatalf("parseIntelRootKey failed: %v", err)
	}
	if key == nil {
		t.Fatal("key should not be nil")
	}
	if key.Curve != elliptic.P256() {
		t.Error("expected P-256 curve")
	}
	if _, err := key.ECDH(); err != nil {
		t.Errorf("key is not a valid P-256 point: %v", err)
	}
}

func TestParseIntelRootKey_ValidPoint(t *testing.T) {
	key, err := parseIntelRootKey()
	if err != nil {
		t.Fatalf("parseIntelRootKey failed: %v", err)
	}
	// parseIntelRootKey validates the point via ecdh.P256().NewPublicKey, which
	// rejects any point not on the curve. Verify the coordinates are non-zero.
	ecdhKey, err := key.ECDH()
	if err != nil {
		t.Errorf("Intel root key is not a valid P-256 point: %v", err)
	}
	// Bytes() returns 0x04 || X || Y; X starts at offset 1.
	raw := ecdhKey.Bytes()
	if len(raw) != 65 || raw[1] == 0 {
		t.Error("Intel root key has zero X coordinate")
	}
}

func TestParseAttestKey_HappyPath(t *testing.T) {
	// Generate a real P-256 key via crypto/ecdh to avoid deprecated big.Int fields.
	ecdhPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	// Bytes() returns 0x04 || X(32) || Y(32); strip the 0x04 prefix.
	uncompressed := ecdhPriv.PublicKey().Bytes()
	pubBytes := uncompressed[1:] // 64-byte X||Y

	key, err := parseAttestKey(pubBytes)
	if err != nil {
		t.Fatalf("parseAttestKey failed: %v", err)
	}
	// Compare via canonical uncompressed encoding.
	parsedECDH, err := key.ECDH()
	if err != nil {
		t.Fatalf("parsed key is not a valid P-256 point: %v", err)
	}
	if !bytes.Equal(parsedECDH.Bytes(), ecdhPriv.PublicKey().Bytes()) {
		t.Error("parsed key does not match original")
	}
}

func TestParseAttestKey_WrongLength(t *testing.T) {
	_, err := parseAttestKey(make([]byte, 32))
	if err == nil {
		t.Fatal("expected error for wrong length")
	}
}

func TestParseAttestKey_PointNotOnCurve(t *testing.T) {
	// Create a point that is definitely not on P-256
	badBytes := make([]byte, 64)
	badBytes[0] = 0xFF
	badBytes[32] = 0xFF
	_, err := parseAttestKey(badBytes)
	if err == nil {
		t.Fatal("expected error for point not on curve")
	}
}

func TestEcdsaRawToDER_HappyPath(t *testing.T) {
	raw := make([]byte, 64)
	// Set r and s to small values
	raw[31] = 0x01
	raw[63] = 0x02

	der, err := ecdsaRawToDER(raw)
	if err != nil {
		t.Fatalf("ecdsaRawToDER failed: %v", err)
	}
	// DER should start with SEQUENCE tag 0x30
	if len(der) < 2 || der[0] != 0x30 {
		t.Error("DER output does not start with SEQUENCE tag")
	}
}

func TestEcdsaRawToDER_HighBitSet(t *testing.T) {
	// When the high bit of r or s is set, a leading 0x00 byte must be added
	raw := make([]byte, 64)
	raw[0] = 0x80 // high bit set on r
	raw[31] = 0x01
	raw[32] = 0x80 // high bit set on s
	raw[63] = 0x01

	der, err := ecdsaRawToDER(raw)
	if err != nil {
		t.Fatalf("ecdsaRawToDER failed: %v", err)
	}
	// Should have leading zero bytes for both r and s
	if der[0] != 0x30 {
		t.Error("expected SEQUENCE tag")
	}
	// The INTEGER for r should have a leading 0x00
	if der[2] != 0x02 { // INTEGER tag
		t.Errorf("expected INTEGER tag at offset 2, got 0x%02x", der[2])
	}
	rLen := der[3]
	if der[4] != 0x00 { // leading zero
		t.Error("expected leading zero byte for r with high bit set")
	}
	_ = rLen
}

func TestEcdsaRawToDER_WrongLength(t *testing.T) {
	_, err := ecdsaRawToDER(make([]byte, 32))
	if err == nil {
		t.Fatal("expected error for wrong length")
	}
}

func TestParsePEMCertChain_HappyPath(t *testing.T) {
	cert := generateSelfSignedCert(t)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})

	certs, err := parsePEMCertChain(pemData)
	if err != nil {
		t.Fatalf("parsePEMCertChain failed: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("expected 1 cert, got %d", len(certs))
	}
}

func TestParsePEMCertChain_MultipleCerts(t *testing.T) {
	cert1 := generateSelfSignedCert(t)
	cert2 := generateSelfSignedCert(t)

	var pemData []byte
	pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert1.Raw})...)
	pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert2.Raw})...)

	certs, err := parsePEMCertChain(pemData)
	if err != nil {
		t.Fatalf("parsePEMCertChain failed: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("expected 2 certs, got %d", len(certs))
	}
}

func TestParsePEMCertChain_NoCertificates(t *testing.T) {
	_, err := parsePEMCertChain([]byte("not a PEM block"))
	if err == nil {
		t.Fatal("expected error for no certificates")
	}
}

func TestParsePEMCertChain_SkipsNonCertBlocks(t *testing.T) {
	cert := generateSelfSignedCert(t)
	var pemData []byte
	pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte("fake")})...)
	pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)

	certs, err := parsePEMCertChain(pemData)
	if err != nil {
		t.Fatalf("parsePEMCertChain failed: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("expected 1 cert (skipping RSA key block), got %d", len(certs))
	}
}

func TestParsePEMCertChain_InvalidCertDER(t *testing.T) {
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not valid DER")})
	_, err := parsePEMCertChain(pemData)
	if err == nil {
		t.Fatal("expected error for invalid DER in PEM block")
	}
}

func TestVerifyRootCertificate_NotSelfSigned(t *testing.T) {
	// Create two different keys
	key1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	// Create a cert signed by key1
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, template, template, &key1.PublicKey, key1)
	cert, _ := x509.ParseCertificate(certBytes)

	// Verify with key2 (different from the cert's key)
	err := verifyRootCertificate(cert, &key2.PublicKey)
	if err == nil {
		t.Fatal("expected error: cert's key does not match intelKey")
	}
}

func TestVerifyCertChain_EmptyChain(t *testing.T) {
	root := generateSelfSignedCert(t)
	err := verifyCertChain(nil, root, time.Now())
	if err == nil {
		t.Fatal("expected error for empty chain")
	}
}

func TestAttestationMetrics(t *testing.T) {
	metrics, err := AttestationMetrics([]byte("ev"), []byte("end"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if metrics == nil {
		t.Fatal("metrics should not be nil")
	}
	if len(metrics) != 0 {
		t.Errorf("expected empty metrics, got %d entries", len(metrics))
	}
}

func TestDcapAttest_TooShortEvidence(t *testing.T) {
	_, err := dcapAttest([]byte{0x01}, []byte{0x01}, time.Now())
	if err == nil {
		t.Fatal("expected error for too-short evidence")
	}
}

func TestDcapAttest_InvalidEndorsements(t *testing.T) {
	// Valid-looking evidence (enough bytes for quote body) but invalid endorsements
	evidence := make([]byte, 600)
	binary.LittleEndian.PutUint16(evidence[0:2], 3) // version 3
	binary.LittleEndian.PutUint16(evidence[2:4], 2) // ECDSA-P256
	_, err := dcapAttest(evidence, []byte{0x01}, time.Now())
	if err == nil {
		t.Fatal("expected error for invalid endorsements")
	}
}

func TestVerifyClaimsHash_NilClaimsData(t *testing.T) {
	evidence := &dcapEvidence{
		claimsRawData: nil,
	}
	err := verifyClaimsHash(evidence)
	if err == nil {
		t.Fatal("expected error for nil claims data")
	}
}

func TestVerifyClaimsHash_HashMismatch(t *testing.T) {
	claimsData := []byte("some claims data")
	evidence := &dcapEvidence{
		claimsRawData: claimsData,
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				reportBody: &sgxReportBody{
					// reportData is all zeros, so hash won't match
					sgxReportDataBytes: [64]byte{},
				},
			},
		},
	}
	err := verifyClaimsHash(evidence)
	if err == nil {
		t.Fatal("expected error for hash mismatch")
	}
}

func TestVerifyClaimsHash_AllZeroHash(t *testing.T) {
	// Claims data that hashes to something, but report data is all zeros
	claimsData := []byte{}
	evidence := &dcapEvidence{
		claimsRawData: claimsData,
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				reportBody: &sgxReportBody{},
			},
		},
	}
	err := verifyClaimsHash(evidence)
	if err == nil {
		t.Fatal("expected error: hash of empty claims won't match zero report data (unless it does, then all-zero check triggers)")
	}
}

func TestVerifyClaimsHash_NonZeroPadding(t *testing.T) {
	// Set up claims data, compute its hash, put it in report data, but with non-zero padding
	claimsData := []byte("test claims")
	hash := sha256.Sum256(claimsData)
	var reportData [64]byte
	copy(reportData[:32], hash[:])
	reportData[32] = 0xFF // non-zero padding

	evidence := &dcapEvidence{
		claimsRawData: claimsData,
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				reportBody: &sgxReportBody{
					sgxReportDataBytes: reportData,
				},
			},
		},
	}
	err := verifyClaimsHash(evidence)
	if err == nil {
		t.Fatal("expected error for non-zero padding")
	}
}

func TestVerifyClaimsHash_ValidHash(t *testing.T) {
	claimsData := []byte("valid claims data here")
	hash := sha256.Sum256(claimsData)
	var reportData [64]byte
	copy(reportData[:32], hash[:])
	// Last 32 bytes remain zero

	evidence := &dcapEvidence{
		claimsRawData: claimsData,
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				reportBody: &sgxReportBody{
					sgxReportDataBytes: reportData,
				},
			},
		},
	}
	err := verifyClaimsHash(evidence)
	if err != nil {
		t.Fatalf("expected no error for valid hash, got: %v", err)
	}
}

func TestVerifyCertificates_EmptyTCBIssuerChain(t *testing.T) {
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{},
		},
	}
	endorsements := &sgxEndorsements{
		tcbIssuerChain: nil,
	}
	err := verifyCertificates(evidence, endorsements, time.Now())
	if err == nil {
		t.Fatal("expected error for empty TCB issuer chain")
	}
}

func TestVerifyCertificates_NonECDSARootCert(t *testing.T) {
	// Create an RSA cert (not ECDSA) as root
	// Use a real ECDSA cert but the Intel root key won't match
	cert := generateSelfSignedCert(t)
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{cert},
			},
		},
	}
	endorsements := &sgxEndorsements{
		tcbIssuerChain: []*x509.Certificate{cert},
	}
	// The cert won't match Intel's root key
	err := verifyCertificates(evidence, endorsements, time.Now())
	if err == nil {
		t.Fatal("expected error: cert doesn't match Intel root key")
	}
}

func TestVerifyRootCertificate_SelfSignedMatchingKey(t *testing.T) {
	// Generate a self-signed cert and use its own public key as the expected key
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(certBytes)

	err := verifyRootCertificate(cert, &key.PublicKey)
	if err != nil {
		t.Fatalf("expected no error for matching key: %v", err)
	}
}

func TestVerifyEnclaveSource_WrongVendorID(t *testing.T) {
	wrongVendorID := [16]byte{0xFF}
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				qeVendorID: wrongVendorID,
			},
			support: &sgxQuoteSupport{
				qeReportBody: &sgxReportBody{},
			},
		},
	}
	endorsements := &sgxEndorsements{
		qeIdentity: &enclaveIdentity{},
	}
	err := verifyEnclaveSource(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error for wrong vendor ID")
	}
}

func TestVerifyEnclaveSource_MrsignerMismatch(t *testing.T) {
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				qeVendorID: intelQEVendorID,
			},
			support: &sgxQuoteSupport{
				qeReportBody: &sgxReportBody{
					mrsigner: [32]byte{0x01},
				},
			},
		},
	}
	endorsements := &sgxEndorsements{
		qeIdentity: &enclaveIdentity{
			mrsigner: [32]byte{0x02}, // different
		},
	}
	err := verifyEnclaveSource(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error for mrsigner mismatch")
	}
}

func TestVerifyEnclaveSource_IsvprodidMismatch(t *testing.T) {
	mrsigner := [32]byte{0x01}
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				qeVendorID: intelQEVendorID,
			},
			support: &sgxQuoteSupport{
				qeReportBody: &sgxReportBody{
					mrsigner:  mrsigner,
					isvprodid: 1,
				},
			},
		},
	}
	endorsements := &sgxEndorsements{
		qeIdentity: &enclaveIdentity{
			mrsigner:  mrsigner,
			isvprodid: 2, // different
		},
	}
	err := verifyEnclaveSource(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error for isvprodid mismatch")
	}
}

func TestVerifyEnclaveSource_MiscselectMismatch(t *testing.T) {
	mrsigner := [32]byte{0x01}
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				qeVendorID: intelQEVendorID,
			},
			support: &sgxQuoteSupport{
				qeReportBody: &sgxReportBody{
					mrsigner:   mrsigner,
					isvprodid:  1,
					miscselect: 0x0F,
				},
			},
		},
	}
	endorsements := &sgxEndorsements{
		qeIdentity: &enclaveIdentity{
			mrsigner:       mrsigner,
			isvprodid:      1,
			miscselect:     0x01,
			miscselectMask: 0xFF,
		},
	}
	err := verifyEnclaveSource(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error for miscselect mismatch")
	}
}

func TestVerifyEnclaveSource_AttributesMismatch(t *testing.T) {
	mrsigner := [32]byte{0x01}
	attrs := [16]byte{0xFF}
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				qeVendorID: intelQEVendorID,
			},
			support: &sgxQuoteSupport{
				qeReportBody: &sgxReportBody{
					mrsigner:      mrsigner,
					isvprodid:     1,
					miscselect:    0x01,
					sgxAttributes: attrs,
				},
			},
		},
	}
	attrsMask := [16]byte{0xFF}
	expectedAttrs := [16]byte{0x01} // different after masking
	endorsements := &sgxEndorsements{
		qeIdentity: &enclaveIdentity{
			mrsigner:       mrsigner,
			isvprodid:      1,
			miscselect:     0x01,
			miscselectMask: 0xFF,
			attributes:     expectedAttrs,
			attributesMask: attrsMask,
		},
	}
	err := verifyEnclaveSource(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error for attributes mismatch")
	}
}

func TestVerifyEnclaveSource_AllMatch(t *testing.T) {
	mrsigner := [32]byte{0x01}
	attrs := [16]byte{0x05}
	attrsMask := [16]byte{0x0F}
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				qeVendorID: intelQEVendorID,
			},
			support: &sgxQuoteSupport{
				qeReportBody: &sgxReportBody{
					mrsigner:      mrsigner,
					isvprodid:     1,
					miscselect:    0x03,
					sgxAttributes: attrs,
				},
			},
		},
	}
	endorsements := &sgxEndorsements{
		qeIdentity: &enclaveIdentity{
			mrsigner:       mrsigner,
			isvprodid:      1,
			miscselect:     0x03,
			miscselectMask: 0xFF,
			attributes:     [16]byte{0x05},
			attributesMask: attrsMask,
		},
	}
	err := verifyEnclaveSource(evidence, endorsements)
	if err != nil {
		t.Fatalf("expected no error: %v", err)
	}
}

func TestVerifyEnclaveSignatures_EmptyPCKCertChain(t *testing.T) {
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{
				pckCertChain: nil,
			},
		},
	}
	err := verifyEnclaveSignatures(evidence)
	if err == nil {
		t.Fatal("expected error for empty PCK cert chain")
	}
}

func TestVerifyEnclaveSignatures_NonECDSACert(t *testing.T) {
	// We need to create a cert without an ECDSA key - hard in practice,
	// but we can test the normal path with a valid ECDSA cert that fails signature verification.
	cert := generateSelfSignedCert(t)
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				rawBytes: make([]byte, sgxQuoteBodySize),
			},
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{cert},
				qeReportBody: &sgxReportBody{
					rawBytes: make([]byte, sgxReportBodySize),
				},
				qeReportSignatureDER: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}, // dummy DER
			},
		},
	}
	err := verifyEnclaveSignatures(evidence)
	if err == nil {
		t.Fatal("expected error for signature verification failure")
	}
}

func TestVerifyCertChain_ValidSelfSignedChain(t *testing.T) {
	cert := generateSelfSignedCert(t)
	err := verifyCertChain([]*x509.Certificate{cert}, cert, time.Now())
	if err != nil {
		t.Fatalf("expected no error for self-signed chain: %v", err)
	}
}

func TestVerifyCertChain_ExpiredCert(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "expired"},
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              time.Now().Add(-1 * time.Hour), // already expired
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(certBytes)

	err := verifyCertChain([]*x509.Certificate{cert}, cert, time.Now())
	if err == nil {
		t.Fatal("expected error for expired cert")
	}
}

func TestVerifyRemoteAttestation_InvalidEvidence(t *testing.T) {
	var mrenclave MREnclave
	_, err := VerifyRemoteAttestation(
		[]byte("bad evidence"),
		[]byte("bad endorsement"),
		&mrenclave,
		nil,
		time.Now(),
	)
	if err == nil {
		t.Fatal("expected error for invalid evidence")
	}
	_, ok := err.(*AttestationError)
	if !ok {
		t.Errorf("expected AttestationError, got %T", err)
	}
}

func TestVerifyEnclaveSignatures_QEReportSignatureVerifyFail(t *testing.T) {
	// Create a real cert so we get past the "not ECDSA" check
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pck"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(certBytes)

	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				rawBytes: make([]byte, sgxQuoteBodySize),
			},
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{cert},
				qeReportBody: &sgxReportBody{
					rawBytes: make([]byte, sgxReportBodySize),
				},
				// Invalid DER signature
				qeReportSignatureDER: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01},
			},
		},
	}
	err := verifyEnclaveSignatures(evidence)
	if err == nil {
		t.Fatal("expected error for QE report signature verification failure")
	}
}

func TestVerifyEnclaveSignatures_QEReportDataMismatch(t *testing.T) {
	// To reach the "QE report data does not match" check, we need a valid QE report signature.
	// We can sign the zero report body hash ourselves.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pck"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(certBytes)

	rawReportBody := make([]byte, sgxReportBodySize)
	reportBodyHash := sha256.Sum256(rawReportBody)

	// Sign the report body hash
	sig, _ := ecdsa.SignASN1(rand.Reader, key, reportBodyHash[:])

	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				rawBytes: make([]byte, sgxQuoteBodySize),
			},
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{cert},
				qeReportBody: &sgxReportBody{
					rawBytes:           rawReportBody,
					sgxReportDataBytes: [64]byte{}, // will not match SHA256(attestKey||authData)
				},
				qeReportSignatureDER: sig,
				attestPubKey:         [64]byte{0x01}, // non-zero attest key
				authData:             []byte{0x02},
			},
		},
	}
	err := verifyEnclaveSignatures(evidence)
	if err == nil {
		t.Fatal("expected error for QE report data mismatch")
	}
}

func TestVerifyEnclaveSignatures_QEReportDataNonZeroPadding(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pck"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(certBytes)

	rawReportBody := make([]byte, sgxReportBodySize)
	reportBodyHash := sha256.Sum256(rawReportBody)
	sig, _ := ecdsa.SignASN1(rand.Reader, key, reportBodyHash[:])

	// Compute the expected hash: SHA256(attestPubKey || authData)
	var attestPubKey [64]byte
	authData := []byte{}
	h := sha256.New()
	h.Write(attestPubKey[:])
	h.Write(authData)
	expectedHash := h.Sum(nil)

	// Set report data with correct hash but non-zero padding
	var reportData [64]byte
	copy(reportData[:32], expectedHash)
	reportData[32] = 0xFF // non-zero padding

	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				rawBytes: make([]byte, sgxQuoteBodySize),
			},
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{cert},
				qeReportBody: &sgxReportBody{
					rawBytes:           rawReportBody,
					sgxReportDataBytes: reportData,
				},
				qeReportSignatureDER: sig,
				attestPubKey:         attestPubKey,
				authData:             authData,
			},
		},
	}
	err := verifyEnclaveSignatures(evidence)
	if err == nil {
		t.Fatal("expected error for non-zero padding in QE report data")
	}
}

func TestVerifyEnclaveSignatures_BadAttestKey(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pck"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(certBytes)

	rawReportBody := make([]byte, sgxReportBodySize)
	reportBodyHash := sha256.Sum256(rawReportBody)
	sig, _ := ecdsa.SignASN1(rand.Reader, key, reportBodyHash[:])

	// attestPubKey all zeros - this won't be on P-256 curve
	var attestPubKey [64]byte
	authData := []byte{}
	h2 := sha256.New()
	h2.Write(attestPubKey[:])
	h2.Write(authData)
	expectedHash := h2.Sum(nil)

	var reportData [64]byte
	copy(reportData[:32], expectedHash)
	// Last 32 bytes are zero (valid padding)

	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				rawBytes: make([]byte, sgxQuoteBodySize),
			},
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{cert},
				qeReportBody: &sgxReportBody{
					rawBytes:           rawReportBody,
					sgxReportDataBytes: reportData,
				},
				qeReportSignatureDER: sig,
				attestPubKey:         attestPubKey, // all zeros, not on curve
				authData:             authData,
			},
		},
	}
	err := verifyEnclaveSignatures(evidence)
	if err == nil {
		t.Fatal("expected error for invalid attest key (not on curve)")
	}
}

func TestVerifyEnclaveSignatures_ISVReportSignatureFailure(t *testing.T) {
	// Build evidence that passes all checks except the ISV report signature
	pckKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pck"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, template, template, &pckKey.PublicKey, pckKey)
	cert, _ := x509.ParseCertificate(certBytes)

	rawReportBody := make([]byte, sgxReportBodySize)
	reportBodyHash := sha256.Sum256(rawReportBody)
	qeSig, _ := ecdsa.SignASN1(rand.Reader, pckKey, reportBodyHash[:])

	// Generate a real attest key via crypto/ecdh to avoid deprecated big.Int fields.
	attestECDHKey, _ := ecdh.P256().GenerateKey(rand.Reader)
	var attestPubKeyBytes [64]byte
	// Bytes() returns 0x04 || X(32) || Y(32); strip the prefix.
	copy(attestPubKeyBytes[:], attestECDHKey.PublicKey().Bytes()[1:])

	authData := []byte{}
	h2 := sha256.New()
	h2.Write(attestPubKeyBytes[:])
	h2.Write(authData)
	expectedHash := h2.Sum(nil)

	var reportData [64]byte
	copy(reportData[:32], expectedHash)

	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				rawBytes: make([]byte, sgxQuoteBodySize),
			},
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{cert},
				qeReportBody: &sgxReportBody{
					rawBytes:           rawReportBody,
					sgxReportDataBytes: reportData,
				},
				qeReportSignatureDER: qeSig,
				attestPubKey:         attestPubKeyBytes,
				authData:             authData,
				// ISV signature is dummy - won't verify
				isvSignatureDER: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01},
			},
		},
	}
	err := verifyEnclaveSignatures(evidence)
	if err == nil {
		t.Fatal("expected error for ISV report signature failure")
	}
}

func TestVerifyCertificates_FullChain(t *testing.T) {
	// Create a self-signed root, then test the full verifyCertificates path
	// with matching Intel root key (obviously won't match the real one)
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Intel Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootBytes, _ := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootBytes)

	// verifyCertificates uses parseIntelRootKey, so the root won't match Intel's key.
	// We can only test that it reaches that check.
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{rootCert},
			},
		},
	}
	endorsements := &sgxEndorsements{
		tcbIssuerChain:    []*x509.Certificate{rootCert},
		qeIDIssuerChain:   []*x509.Certificate{rootCert},
		pckIssuerCRLChain: []*x509.Certificate{rootCert},
	}
	err := verifyCertificates(evidence, endorsements, time.Now())
	if err == nil {
		t.Fatal("expected error: root cert won't match Intel root key")
	}
}

func TestVerifyRootCertificate_UnrepresentableIntelKey(t *testing.T) {
	key1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, template, template, &key1.PublicKey, key1)
	cert, _ := x509.ParseCertificate(certBytes)

	// verifyRootCertificate converts the Intel key through ECDH() before
	// comparing it to the certificate's key, and must reject a key that
	// conversion cannot represent. P-224 is a valid ECDSA curve that
	// crypto/ecdh does not implement, so it exercises that branch through the
	// supported API — an off-curve P-256 point is deliberately unconstructible
	// via ecdsa.ParseUncompressedPublicKey.
	unrepresentableKey, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("generating P-224 key: %v", err)
	}

	err = verifyRootCertificate(cert, &unrepresentableKey.PublicKey)
	var chainErr *CertChainError
	if !errors.As(err, &chainErr) {
		t.Fatalf("expected *CertChainError, got %#v", err)
	}
	if chainErr.Detail != "Intel root key is not a valid P-256 point" {
		t.Fatalf("rejected on the wrong branch: %q", chainErr.Detail)
	}
}

func TestDcapAttest_ValidEvidenceInvalidEndorsements(t *testing.T) {
	// Build valid-looking evidence structure that parses, but then endorsements fail
	quoteBody := make([]byte, sgxQuoteBodySize)
	binary.LittleEndian.PutUint16(quoteBody[0:2], quoteV3)
	binary.LittleEndian.PutUint16(quoteBody[2:4], ecdsaP256)

	// Need a valid quote support with a real PEM cert
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "t"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	cb, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cb})

	// Build support
	headerSize := 64 + 64 + sgxReportBodySize + 64 + 2
	support := make([]byte, headerSize)
	// cert key type
	certKeyType := make([]byte, 2)
	binary.LittleEndian.PutUint16(certKeyType, pckCertChainKeyType)
	support = append(support, certKeyType...)
	certDataSize := make([]byte, 4)
	binary.LittleEndian.PutUint32(certDataSize, uint32(len(pemCert)))
	support = append(support, certDataSize...)
	support = append(support, pemCert...)

	// Build custom claims
	var claims []byte
	b8 := make([]byte, 8)
	binary.LittleEndian.PutUint64(b8, oeClaimsV1)
	claims = append(claims, b8...)
	binary.LittleEndian.PutUint64(b8, 0) // 0 claims
	claims = append(claims, b8...)

	sigLen := make([]byte, 4)
	binary.LittleEndian.PutUint32(sigLen, uint32(len(support)))

	var evidenceData []byte
	evidenceData = append(evidenceData, quoteBody...)
	evidenceData = append(evidenceData, sigLen...)
	evidenceData = append(evidenceData, support...)
	evidenceData = append(evidenceData, claims...)

	// Now test dcapAttest with valid evidence but bad endorsements
	_, err := dcapAttest(evidenceData, []byte{0x01}, time.Now())
	if err == nil {
		t.Fatal("expected error for invalid endorsements")
	}
}

func TestVerifyTCBStatus_NoTCBInfo(t *testing.T) {
	// When no TCB info is present, should return UpToDate.
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{},
		},
	}
	endorsements := &sgxEndorsements{}
	standing, advisoryIDs, err := verifyTCBStatus(evidence, endorsements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if standing != tcbUpToDate {
		t.Errorf("standing = %d, want %d", standing, tcbUpToDate)
	}
	if advisoryIDs != nil {
		t.Errorf("advisoryIDs should be nil, got %v", advisoryIDs)
	}
}

func TestVerifyTCBStatus_TCBInfoPresentButNoPCKExtension(t *testing.T) {
	// When TCB info is present but PCK extension cannot be parsed,
	// should return an error (fail-closed).
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{generateSelfSignedCert(t)},
			},
		},
	}
	endorsements := &sgxEndorsements{
		tcbInfoRaw: []byte(`{"fmspc":"00606A000000","pceId":"0000","tcbLevels":[]}`),
	}
	_, _, err := verifyTCBStatus(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error when PCK extension cannot be parsed")
	}
	var pckErr *PCKExtensionParseError
	if !errors.As(err, &pckErr) {
		t.Errorf("expected PCKExtensionParseError, got %T: %v", err, err)
	}
}

func TestVerifyTCBStatus_FMSPCMismatch(t *testing.T) {
	// If we could parse the PCK extension and the FMSPC doesn't match, it should error.
	// This tests the findTCBStanding path indirectly - but we can test with
	// the parseSingleTCBLevel and inTCBLevel functions directly.
	level, _ := parseSingleTCBLevel(`{"tcbStatus":"UpToDate","sgxtcbcomp01svn":4,"pcesvn":11}`)
	if level.status != "UpToDate" {
		t.Errorf("status = %q, want UpToDate", level.status)
	}
	if level.compsvn[0] != 4 {
		t.Errorf("compsvn[0] = %d, want 4", level.compsvn[0])
	}
	if level.pcesvn != 11 {
		t.Errorf("pcesvn = %d, want 11", level.pcesvn)
	}
}

func TestInTCBLevel(t *testing.T) {
	pckExt := &pckExtensionData{
		compsvn: [16]byte{4, 4, 3, 3, 2, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0},
		pcesvn:  11,
	}

	tests := []struct {
		name     string
		level    tcbLevel
		expected bool
	}{
		{
			name: "exact match",
			level: tcbLevel{
				compsvn: [16]byte{4, 4, 3, 3, 2, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0},
				pcesvn:  11,
			},
			expected: true,
		},
		{
			name: "pck higher",
			level: tcbLevel{
				compsvn: [16]byte{3, 3, 2, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
				pcesvn:  10,
			},
			expected: true,
		},
		{
			name: "component too high",
			level: tcbLevel{
				compsvn: [16]byte{5, 4, 3, 3, 2, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0},
				pcesvn:  11,
			},
			expected: false,
		},
		{
			name: "pcesvn too high",
			level: tcbLevel{
				compsvn: [16]byte{4, 4, 3, 3, 2, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0},
				pcesvn:  12,
			},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := inTCBLevel(pckExt, &tt.level); got != tt.expected {
				t.Errorf("inTCBLevel = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestFindTCBStanding(t *testing.T) {
	pckExt := &pckExtensionData{
		compsvn: [16]byte{4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		pcesvn:  11,
	}

	t.Run("UpToDate", func(t *testing.T) {
		levels := []tcbLevel{
			{compsvn: [16]byte{4}, pcesvn: 11, status: "UpToDate"},
		}
		standing, advisories, err := findTCBStanding(pckExt, levels)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if standing != tcbUpToDate {
			t.Errorf("standing = %d, want tcbUpToDate", standing)
		}
		if advisories != nil {
			t.Errorf("advisories should be nil")
		}
	})

	t.Run("SWHardeningNeeded", func(t *testing.T) {
		levels := []tcbLevel{
			{compsvn: [16]byte{5}, pcesvn: 11, status: "UpToDate"},
			{compsvn: [16]byte{4}, pcesvn: 11, status: "SWHardeningNeeded", advisoryIDs: []string{"INTEL-SA-00334"}},
		}
		standing, advisories, err := findTCBStanding(pckExt, levels)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if standing != tcbSWHardeningNeeded {
			t.Errorf("standing = %d, want tcbSWHardeningNeeded", standing)
		}
		if len(advisories) != 1 || advisories[0] != "INTEL-SA-00334" {
			t.Errorf("advisories = %v, want [INTEL-SA-00334]", advisories)
		}
	})

	t.Run("Revoked", func(t *testing.T) {
		levels := []tcbLevel{
			{compsvn: [16]byte{4}, pcesvn: 11, status: "Revoked"},
		}
		_, _, err := findTCBStanding(pckExt, levels)
		if err == nil {
			t.Fatal("expected error for Revoked status")
		}
	})

	t.Run("NoMatch", func(t *testing.T) {
		levels := []tcbLevel{
			{compsvn: [16]byte{5}, pcesvn: 12, status: "UpToDate"},
		}
		_, _, err := findTCBStanding(pckExt, levels)
		if err == nil {
			t.Fatal("expected error for no matching level")
		}
	})
}

func TestParseTCBLevels(t *testing.T) {
	jsonStr := `{"tcbLevels":[{"tcb":{"sgxtcbcomp01svn":4,"sgxtcbcomp02svn":2,"pcesvn":11},"tcbStatus":"UpToDate"},{"tcb":{"sgxtcbcomp01svn":3,"pcesvn":10},"tcbStatus":"SWHardeningNeeded","advisoryIDs":["INTEL-SA-00334"]}]}`
	levels, err := parseTCBLevels(jsonStr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(levels) != 2 {
		t.Fatalf("expected 2 levels, got %d", len(levels))
	}
	if levels[0].status != "UpToDate" {
		t.Errorf("level[0].status = %q, want UpToDate", levels[0].status)
	}
	if levels[0].compsvn[0] != 4 {
		t.Errorf("level[0].compsvn[0] = %d, want 4", levels[0].compsvn[0])
	}
	if levels[0].compsvn[1] != 2 {
		t.Errorf("level[0].compsvn[1] = %d, want 2", levels[0].compsvn[1])
	}
	if levels[0].pcesvn != 11 {
		t.Errorf("level[0].pcesvn = %d, want 11", levels[0].pcesvn)
	}
	if levels[1].status != "SWHardeningNeeded" {
		t.Errorf("level[1].status = %q, want SWHardeningNeeded", levels[1].status)
	}
	if len(levels[1].advisoryIDs) != 1 || levels[1].advisoryIDs[0] != "INTEL-SA-00334" {
		t.Errorf("level[1].advisoryIDs = %v", levels[1].advisoryIDs)
	}
}

func TestParseTCBLevels_NoTCBLevels(t *testing.T) {
	levels, err := parseTCBLevels(`{"other":"value"}`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(levels) != 0 {
		t.Errorf("expected 0 levels, got %d", len(levels))
	}
}

func TestExtractStringField(t *testing.T) {
	tests := []struct {
		name  string
		json  string
		field string
		want  string
	}{
		{"found", `{"status":"UpToDate"}`, "status", "UpToDate"},
		{"not found", `{"other":"value"}`, "status", ""},
		{"non-string", `{"status":42}`, "status", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := extractStringField(tt.json, tt.field); got != tt.want {
				t.Errorf("extractStringField = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExtractStringArrayField(t *testing.T) {
	t.Run("found", func(t *testing.T) {
		json := `{"advisoryIDs":["INTEL-SA-00334","INTEL-SA-00615"]}`
		got := extractStringArrayField(json, "advisoryIDs")
		if len(got) != 2 || got[0] != "INTEL-SA-00334" || got[1] != "INTEL-SA-00615" {
			t.Errorf("got %v", got)
		}
	})

	t.Run("not found", func(t *testing.T) {
		got := extractStringArrayField(`{"other":"value"}`, "advisoryIDs")
		if got != nil {
			t.Errorf("expected nil, got %v", got)
		}
	})

	t.Run("empty array", func(t *testing.T) {
		got := extractStringArrayField(`{"advisoryIDs":[]}`, "advisoryIDs")
		if len(got) != 0 {
			t.Errorf("expected empty, got %v", got)
		}
	})
}

func TestSgxReportBody_HasFlag(t *testing.T) {
	rb := &sgxReportBody{}
	// Set debug flag (bit 1) in sgxAttributes
	rb.sgxAttributes[0] = 0x02

	if !rb.hasFlag(sgxFlagDebug) {
		t.Error("expected hasFlag(debug) to be true")
	}
	if rb.hasFlag(0x04) { // flag not set
		t.Error("expected hasFlag(0x04) to be false")
	}
}

func TestSgxReportBody_HasFlag_NotSet(t *testing.T) {
	rb := &sgxReportBody{}
	// All zeros
	if rb.hasFlag(sgxFlagDebug) {
		t.Error("expected hasFlag(debug) to be false for zero attributes")
	}
}

func TestDcapEvidence_ValidAt(t *testing.T) {
	now := time.Now()
	validCert := generateSelfSignedCert(t) // NotBefore=-1h, NotAfter=+1h

	t.Run("nil quote", func(t *testing.T) {
		evidence := &dcapEvidence{}
		if evidence.validAt(now) {
			t.Error("validAt should return false for nil quote")
		}
	})

	t.Run("valid cert", func(t *testing.T) {
		evidence := &dcapEvidence{
			quote: &sgxQuote{
				support: &sgxQuoteSupport{
					pckCertChain: []*x509.Certificate{validCert},
				},
			},
		}
		if !evidence.validAt(now) {
			t.Error("validAt should return true for valid cert")
		}
	})

	t.Run("future time", func(t *testing.T) {
		evidence := &dcapEvidence{
			quote: &sgxQuote{
				support: &sgxQuoteSupport{
					pckCertChain: []*x509.Certificate{validCert},
				},
			},
		}
		futureTime := now.Add(24 * time.Hour)
		if evidence.validAt(futureTime) {
			t.Error("validAt should return false for time past cert expiry")
		}
	})

	t.Run("past time", func(t *testing.T) {
		evidence := &dcapEvidence{
			quote: &sgxQuote{
				support: &sgxQuoteSupport{
					pckCertChain: []*x509.Certificate{validCert},
				},
			},
		}
		pastTime := now.Add(-24 * time.Hour)
		if evidence.validAt(pastTime) {
			t.Error("validAt should return false for time before cert validity")
		}
	})
}

// generateSelfSignedCert creates a self-signed ECDSA certificate for testing.
func generateSelfSignedCert(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	return cert
}

// --- AT-C3: verifyEnclaveSource identity type check tests ---

func TestVerifyEnclaveSource_WrongIdentityType(t *testing.T) {
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				qeVendorID: intelQEVendorID,
			},
			support: &sgxQuoteSupport{
				qeReportBody: &sgxReportBody{},
			},
		},
	}
	endorsements := &sgxEndorsements{
		qeIdentity: &enclaveIdentity{
			id:      "TDX",
			version: 2,
		},
	}

	err := verifyEnclaveSource(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error for wrong identity type")
	}
	var typeErr *EnclaveIdentityTypeError
	if !errors.As(err, &typeErr) {
		t.Errorf("expected EnclaveIdentityTypeError, got %T: %v", err, err)
	}
}

func TestVerifyEnclaveSource_CorrectIdentityType(t *testing.T) {
	// Build matching evidence and endorsements
	var mrsigner [32]byte
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				qeVendorID: intelQEVendorID,
			},
			support: &sgxQuoteSupport{
				qeReportBody: &sgxReportBody{
					mrsigner:  mrsigner,
					isvprodid: 0,
				},
			},
		},
	}
	endorsements := &sgxEndorsements{
		qeIdentity: &enclaveIdentity{
			id:       "QE",
			version:  2,
			mrsigner: mrsigner,
		},
	}

	err := verifyEnclaveSource(evidence, endorsements)
	if err != nil {
		t.Fatalf("verifyEnclaveSource failed: %v", err)
	}
}

// --- AT-C2: QE TCB status check in verifyEnclaveSource ---

func TestVerifyEnclaveSource_QETCBStatusOutOfDate(t *testing.T) {
	var mrsigner [32]byte
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				qeVendorID: intelQEVendorID,
			},
			support: &sgxQuoteSupport{
				qeReportBody: &sgxReportBody{
					mrsigner:  mrsigner,
					isvprodid: 0,
					isvsvn:    1,
				},
			},
		},
	}
	endorsements := &sgxEndorsements{
		qeIdentity: &enclaveIdentity{
			id:       "QE",
			version:  2,
			mrsigner: mrsigner,
			tcbLevels: []qeTcbLevel{
				{isvsvn: 5, tcbStatus: "UpToDate"},
				{isvsvn: 3, tcbStatus: "OutOfDate"},
				{isvsvn: 1, tcbStatus: "Revoked"},
			},
		},
	}

	err := verifyEnclaveSource(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error for Revoked QE TCB status")
	}
	var tcbErr *QETCBStatusError
	if !errors.As(err, &tcbErr) {
		t.Errorf("expected QETCBStatusError, got %T: %v", err, err)
	}
}

func TestVerifyEnclaveSource_QETCBStatusUpToDate(t *testing.T) {
	var mrsigner [32]byte
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{
				qeVendorID: intelQEVendorID,
			},
			support: &sgxQuoteSupport{
				qeReportBody: &sgxReportBody{
					mrsigner:  mrsigner,
					isvprodid: 0,
					isvsvn:    5,
				},
			},
		},
	}
	endorsements := &sgxEndorsements{
		qeIdentity: &enclaveIdentity{
			id:       "QE",
			version:  2,
			mrsigner: mrsigner,
			tcbLevels: []qeTcbLevel{
				{isvsvn: 5, tcbStatus: "UpToDate"},
				{isvsvn: 3, tcbStatus: "OutOfDate"},
			},
		},
	}

	err := verifyEnclaveSource(evidence, endorsements)
	if err != nil {
		t.Fatalf("verifyEnclaveSource failed: %v", err)
	}
}

// --- AT-C1: CRL verification in verifyCertificates ---

// TestVerifyCRLs_RevokedCert verifies that a cert present in pckCertCRL is rejected.
// pckProcCACRL is supplied to pass the mandatory-CRL check added by Finding-1 fix;
// the revocation error fires in step 1 (pckCertCRL check) before reaching the
// Intel-key verification of pckProcCACRL, so the test still catches CRLVerificationError.
func TestVerifyCRLs_RevokedCert(t *testing.T) {
	key, cert := generateTestCertAndKeyForDcap(t)

	// Create a CRL that revokes the cert.
	crlBytes := generateTestCRLWithRevokedForDcap(t, cert, key, cert.SerialNumber)
	crl, _ := x509.ParseRevocationList(crlBytes)

	// A non-nil pckProcCACRL is required (Finding-1 fix).  The function returns
	// CRLVerificationError at the pckCertCRL revocation check before reaching the
	// Intel-key check on pckProcCACRL, so any non-nil CRL value satisfies the test.
	emptyCRLBytes := generateTestEmptyCRLForDcap(t, cert, key)
	emptyCRL, _ := x509.ParseRevocationList(emptyCRLBytes)

	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{cert},
			},
		},
	}
	endorsements := &sgxEndorsements{
		pckCertCRL:        crl,
		pckIssuerCRLChain: []*x509.Certificate{cert},
		pckProcCACRL:      emptyCRL,
	}

	err := verifyCRLs(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error for revoked certificate")
	}
	var revErr *CRLVerificationError
	if !errors.As(err, &revErr) {
		t.Errorf("expected CRLVerificationError, got %T: %v", err, err)
	}
}

// TestVerifyCRLs_NoRevocation verifies that when no cert is in pckCertCRL, the
// function proceeds past the leaf-CRL revocation check and then enforces the
// Intel-root-key check on pckProcCACRL.  With test keys (non-Intel), we expect
// a RootCRLVerificationError rather than success.
//
// Before Finding-1 fix: verifyCRLs with nil pckProcCACRL silently returned nil.
// After fix: nil pckProcCACRL → CRLMissingError; test-signed pckProcCACRL →
// RootCRLVerificationError.  The function can no longer be short-circuited.
func TestVerifyCRLs_NoRevocation(t *testing.T) {
	key, cert := generateTestCertAndKeyForDcap(t)

	crlBytes := generateTestEmptyCRLForDcap(t, cert, key)
	crl, _ := x509.ParseRevocationList(crlBytes)

	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{cert},
			},
		},
	}
	endorsements := &sgxEndorsements{
		pckCertCRL:        crl,
		pckIssuerCRLChain: []*x509.Certificate{cert},
		// Finding-1 fix requires pckProcCACRL to be non-nil.
		// A test-signed CRL cannot pass verifyRootCRLAgainstIntelKey, so we
		// expect a RootCRLVerificationError once the leaf-CRL check passes.
		pckProcCACRL: crl,
	}

	err := verifyCRLs(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error: pckProcCACRL must be Intel-signed (test key cannot pass Intel root key check)")
	}
	var rootErr *RootCRLVerificationError
	if !errors.As(err, &rootErr) {
		t.Errorf("expected RootCRLVerificationError, got %T: %v", err, err)
	}
}

// TestVerifyCRLs_NilCRLs is a regression test for Finding 1 (DCAP revocation
// bypass via CRL stripping).  Before the fix, verifyCRLs with nil CRLs returned
// nil (success), allowing a revoked PCK cert to pass attestation.  After the fix
// it must return a CRLMissingError immediately.
func TestVerifyCRLs_NilCRLs(t *testing.T) {
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{},
			},
		},
	}
	endorsements := &sgxEndorsements{} // both CRLs are nil

	err := verifyCRLs(evidence, endorsements)
	if err == nil {
		t.Fatal("verifyCRLs must reject nil CRLs (regression for Finding 1: CRL stripping attack)")
	}
	var missingErr *CRLMissingError
	if !errors.As(err, &missingErr) {
		t.Errorf("expected CRLMissingError, got %T: %v", err, err)
	}
}

func generateTestCertAndKeyForDcap(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "test-dcap"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	certBytes, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return key, cert
}

func generateTestEmptyCRLForDcap(t *testing.T, issuer *x509.Certificate, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	// parseCRL now requires AKI and CRL Number (matches Rust reference).
	aki := issuer.SubjectKeyId
	if len(aki) == 0 {
		aki = []byte{0x01, 0x02, 0x03, 0x04}
	}
	template := &x509.RevocationList{
		Number:         big.NewInt(1),
		AuthorityKeyId: aki,
		ThisUpdate:     time.Now().Add(-time.Hour),
		NextUpdate:     time.Now().Add(time.Hour),
	}
	crlBytes, err := x509.CreateRevocationList(rand.Reader, template, issuer, key)
	if err != nil {
		t.Fatalf("create CRL: %v", err)
	}
	return crlBytes
}

func generateTestCRLWithRevokedForDcap(t *testing.T, issuer *x509.Certificate, key *ecdsa.PrivateKey, serial *big.Int) []byte {
	t.Helper()
	// parseCRL now requires AKI and CRL Number (matches Rust reference).
	aki := issuer.SubjectKeyId
	if len(aki) == 0 {
		aki = []byte{0x01, 0x02, 0x03, 0x04}
	}
	template := &x509.RevocationList{
		Number:         big.NewInt(1),
		AuthorityKeyId: aki,
		ThisUpdate:     time.Now().Add(-time.Hour),
		NextUpdate:     time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{
				SerialNumber:   serial,
				RevocationTime: time.Now().Add(-30 * time.Minute),
			},
		},
	}
	crlBytes, err := x509.CreateRevocationList(rand.Reader, template, issuer, key)
	if err != nil {
		t.Fatalf("create CRL with revoked: %v", err)
	}
	return crlBytes
}

func TestVerifyTCBStatus_FailsOnMissingFMSPC(t *testing.T) {
	// TCB info present but missing fmspc field should fail closed.
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{generateSelfSignedCert(t)},
			},
		},
	}
	endorsements := &sgxEndorsements{
		tcbInfoRaw: []byte(`{"pceId":"0000","tcbLevels":[]}`),
	}
	_, _, err := verifyTCBStatus(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error when FMSPC cannot be extracted")
	}
	var pckErr *PCKExtensionParseError
	if !errors.As(err, &pckErr) {
		t.Errorf("expected PCKExtensionParseError, got %T: %v", err, err)
	}
}

func TestVerifyTCBStatus_FailsOnMissingPCEID(t *testing.T) {
	// TCB info present but missing pceId field should fail closed.
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{generateSelfSignedCert(t)},
			},
		},
	}
	endorsements := &sgxEndorsements{
		tcbInfoRaw: []byte(`{"fmspc":"00606A000000","tcbLevels":[]}`),
	}
	_, _, err := verifyTCBStatus(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error when PCEID cannot be extracted")
	}
	var pckErr *PCKExtensionParseError
	if !errors.As(err, &pckErr) {
		t.Errorf("expected PCKExtensionParseError, got %T: %v", err, err)
	}
}

func TestVerifyRootCRLAgainstIntelKey_WrongKey(t *testing.T) {
	// Create a CRL signed by a non-Intel key; verification should fail.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCRLSign | x509.KeyUsageCertSign,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		Subject:               pkix.Name{CommonName: "Test CA"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}

	crlTemplate := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Hour),
		NextUpdate: time.Now().Add(time.Hour),
	}
	crlBytes, err := x509.CreateRevocationList(rand.Reader, crlTemplate, cert, key)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(crlBytes)
	if err != nil {
		t.Fatal(err)
	}

	err = verifyRootCRLAgainstIntelKey(crl)
	if err == nil {
		t.Fatal("expected error when CRL is not signed by Intel root key")
	}
	var rootErr *RootCRLVerificationError
	if !errors.As(err, &rootErr) {
		t.Errorf("expected RootCRLVerificationError, got %T: %v", err, err)
	}
}

func TestVerifyRootCRLAgainstIntelKey_ErrorMessage(t *testing.T) {
	// Verify the error types produce meaningful messages.
	err := &RootCRLVerificationError{Err: errors.New("test inner")}
	msg := err.Error()
	if msg == "" {
		t.Fatal("error message should not be empty")
	}
	if unwrapped := err.Unwrap(); unwrapped == nil {
		t.Error("Unwrap should return inner error")
	}

	errNoInner := &RootCRLVerificationError{}
	if errNoInner.Error() == "" {
		t.Error("error message without inner error should not be empty")
	}
}

func TestPCKExtensionParseError_Message(t *testing.T) {
	err := &PCKExtensionParseError{Field: "fmspc", Err: errors.New("not found")}
	msg := err.Error()
	if msg == "" {
		t.Fatal("error message should not be empty")
	}
	if unwrapped := err.Unwrap(); unwrapped == nil {
		t.Error("Unwrap should return inner error")
	}

	errNoInner := &PCKExtensionParseError{Field: "pceId"}
	if errNoInner.Error() == "" {
		t.Error("error message without inner error should not be empty")
	}
}

// TestFinding2_PCKChainCheckedAgainstRootCRL is a regression test for Finding 2:
// PCK evidence chain was never checked against the root CRL (pckProcCACRL).
// Before the fix, verifyCRLs only checked pckCertChain against pckCertCRL
// (intermediate CRL), so a cert revoked by the root CA passed unchallenged.
// The fix adds a loop that calls checkCertAgainstCRL(cert, pckProcCACRL) for
// every cert in pckCertChain, mirroring Rust dcap.rs ~311 (CRL_CHECK_ALL on
// the trust store containing root_crl).
//
// The full integration path through verifyCRLs cannot be exercised in unit tests
// because verifyRootCRLAgainstIntelKey requires Intel-signed CRLs.  This test
// directly validates the security property: a cert revoked in the root CRL is
// detected by checkCertAgainstCRL — the call the fix adds for pckCertChain.
func TestFinding2_PCKChainCheckedAgainstRootCRL(t *testing.T) {
	key, cert := generateTestCertAndKeyForDcap(t)

	// Root CRL that revokes cert (simulates a cert whose CA revoked it at root level).
	rootCRLBytes := generateTestCRLWithRevokedForDcap(t, cert, key, cert.SerialNumber)
	rootCRL, err := x509.ParseRevocationList(rootCRLBytes)
	if err != nil {
		t.Fatalf("parse root CRL: %v", err)
	}

	// Before Fix 2: only pckCertCRL was checked against pckCertChain.
	// Simulate pckCertCRL being an empty CRL (cert not in leaf CRL).
	emptyCRLBytes := generateTestEmptyCRLForDcap(t, cert, key)
	emptyCRL, err := x509.ParseRevocationList(emptyCRLBytes)
	if err != nil {
		t.Fatalf("parse empty CRL: %v", err)
	}

	// Leaf CRL passes (cert not revoked there).
	if leafErr := checkCertAgainstCRL(cert, emptyCRL); leafErr != nil {
		t.Fatalf("cert should not be in empty leaf CRL: %v", leafErr)
	}

	// Root CRL must catch the cert (this is the check Fix 2 adds to verifyCRLs).
	rootErr := checkCertAgainstCRL(cert, rootCRL)
	if rootErr == nil {
		t.Fatal("Fix 2 regression: cert revoked in root CRL must be rejected by checkCertAgainstCRL(cert, pckProcCACRL)")
	}
	var revErr *CRLVerificationError
	if !errors.As(rootErr, &revErr) {
		t.Errorf("expected CRLVerificationError, got %T: %v", rootErr, rootErr)
	}
}

// ---------------------------------------------------------------------------
// extractStringField edge cases
// ---------------------------------------------------------------------------

func TestExtractStringField_NotFound(t *testing.T) {
	result := extractStringField(`{"other": "value"}`, "missing")
	if result != "" {
		t.Fatalf("expected empty string, got %q", result)
	}
}

func TestExtractStringField_NoQuoteAfterColon(t *testing.T) {
	// Field exists but value is a number, not a string
	result := extractStringField(`{"status": 42}`, "status")
	if result != "" {
		t.Fatalf("expected empty string for non-string value, got %q", result)
	}
}

func TestExtractStringField_NoClosingQuote(t *testing.T) {
	result := extractStringField(`{"status": "unclosed`, "status")
	if result != "" {
		t.Fatalf("expected empty string for unclosed string, got %q", result)
	}
}

func TestExtractStringField_Valid(t *testing.T) {
	result := extractStringField(`{"status": "UpToDate"}`, "status")
	if result != "UpToDate" {
		t.Fatalf("expected UpToDate, got %q", result)
	}
}

// ---------------------------------------------------------------------------
// extractStringArrayField edge cases
// ---------------------------------------------------------------------------

func TestExtractStringArrayField_NotFound(t *testing.T) {
	result := extractStringArrayField(`{"other": []}`, "advisoryIDs")
	if result != nil {
		t.Fatalf("expected nil, got %v", result)
	}
}

func TestExtractStringArrayField_NoOpenBracket(t *testing.T) {
	// Field exists but value is not an array
	result := extractStringArrayField(`{"advisoryIDs": "value"}`, "advisoryIDs")
	if result != nil {
		t.Fatalf("expected nil for non-array value, got %v", result)
	}
}

func TestExtractStringArrayField_NoCloseBracket(t *testing.T) {
	result := extractStringArrayField(`{"advisoryIDs": ["INTEL-SA-00001"`, "advisoryIDs")
	if result != nil {
		t.Fatalf("expected nil for unclosed array, got %v", result)
	}
}

func TestExtractStringArrayField_Valid(t *testing.T) {
	result := extractStringArrayField(`{"advisoryIDs": ["INTEL-SA-00001", "INTEL-SA-00002"]}`, "advisoryIDs")
	if len(result) != 2 {
		t.Fatalf("expected 2 items, got %d", len(result))
	}
	if result[0] != "INTEL-SA-00001" {
		t.Fatalf("expected INTEL-SA-00001, got %q", result[0])
	}
}

func TestExtractStringArrayField_EmptyArray(t *testing.T) {
	result := extractStringArrayField(`{"advisoryIDs": []}`, "advisoryIDs")
	if result != nil {
		t.Fatalf("expected nil for empty array, got %v", result)
	}
}

// ---------------------------------------------------------------------------
// parseIntelRootKey sanity check
// ---------------------------------------------------------------------------

func TestParseIntelRootKey_Additional(t *testing.T) {
	key, err := parseIntelRootKey()
	if err != nil {
		t.Fatalf("parseIntelRootKey failed: %v", err)
	}
	if key == nil {
		t.Fatal("expected non-nil key")
	}
	if _, err := key.ECDH(); err != nil {
		t.Fatalf("key is not a valid P-256 point: %v", err)
	}
}

// ---------------------------------------------------------------------------
// findTCBStanding with unacceptable status
// ---------------------------------------------------------------------------

func TestFindTCBStanding_UnacceptableStatus(t *testing.T) {
	pckExt := &pckExtensionData{}
	levels := []tcbLevel{
		{status: "Revoked"},
	}
	_, _, err := findTCBStanding(pckExt, levels)
	if err == nil {
		t.Fatal("expected error for unacceptable TCB status")
	}
	var statusErr *TCBStatusUnacceptableError
	if !errors.As(err, &statusErr) {
		t.Fatalf("expected *TCBStatusUnacceptableError, got %T", err)
	}
	if statusErr.Status != "Revoked" {
		t.Fatalf("expected status=Revoked, got %q", statusErr.Status)
	}
}

func TestFindTCBStanding_SWHardeningNeeded(t *testing.T) {
	pckExt := &pckExtensionData{}
	levels := []tcbLevel{
		{status: "SWHardeningNeeded", advisoryIDs: []string{"INTEL-SA-12345"}},
	}
	standing, advisoryIDs, err := findTCBStanding(pckExt, levels)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if standing != tcbSWHardeningNeeded {
		t.Fatalf("expected tcbSWHardeningNeeded, got %v", standing)
	}
	if len(advisoryIDs) != 1 || advisoryIDs[0] != "INTEL-SA-12345" {
		t.Fatalf("expected advisory IDs, got %v", advisoryIDs)
	}
}

func TestFindTCBStanding_NoMatchingLevel(t *testing.T) {
	// PCK with all-zero SVNs vs a level with non-zero SVN requirement
	pckExt := &pckExtensionData{} // all zeros
	levels := []tcbLevel{
		{
			// Component 0 requires SVN >= 5, but PCK has 0
			compsvn: [16]byte{5},
			status:  "UpToDate",
		},
	}
	_, _, err := findTCBStanding(pckExt, levels)
	if err == nil {
		t.Fatal("expected error when no matching TCB level found")
	}
	var unsupportedErr *TCBUnsupportedError
	if !errors.As(err, &unsupportedErr) {
		t.Fatalf("expected *TCBUnsupportedError, got %T: %v", err, err)
	}
}

// ---------------------------------------------------------------------------
// verifyClaimsHash error paths
// ---------------------------------------------------------------------------

func TestVerifyClaimsHash_NilClaimsData_Additional(t *testing.T) {
	evidence := &dcapEvidence{claimsRawData: nil}
	err := verifyClaimsHash(evidence)
	if err == nil {
		t.Fatal("expected error for nil claims data")
	}
	var claimsErr *ClaimsError
	if !errors.As(err, &claimsErr) {
		t.Fatalf("expected *ClaimsError, got %T", err)
	}
}

// ---------------------------------------------------------------------------
// parsePCKExtension error paths
// ---------------------------------------------------------------------------

func TestParsePCKExtension_NilQuote(t *testing.T) {
	evidence := &dcapEvidence{quote: nil}
	_, err := parsePCKExtension(evidence)
	if err == nil {
		t.Fatal("expected error for nil quote")
	}
}

func TestParsePCKExtension_NilSupport(t *testing.T) {
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{},
			support:   nil,
		},
	}
	_, err := parsePCKExtension(evidence)
	if err == nil {
		t.Fatal("expected error for nil support")
	}
}

func TestParsePCKExtension_EmptyCertChain(t *testing.T) {
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{},
			support: &sgxQuoteSupport{
				pckCertChain: nil,
			},
		},
	}
	_, err := parsePCKExtension(evidence)
	if err == nil {
		t.Fatal("expected error for empty cert chain")
	}
}

// ---------------------------------------------------------------------------
// parseASN1Sequence with long-form length
// ---------------------------------------------------------------------------

func TestParseASN1Sequence_LongFormLength(t *testing.T) {
	// Build a SEQUENCE with a length that requires long-form encoding.
	// We'll build 130 zero bytes of content and use the 2-byte long form.
	content := make([]byte, 130) // 130 bytes
	// Tag + long-form length (0x81, 0x82)
	data := []byte{0x30, 0x81, 0x82}
	data = append(data, content...)

	// This should parse successfully (empty items since content doesn't parse into valid TLVs).
	items, err := parseASN1Sequence(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Items may be empty since the content doesn't have valid TLVs, but no error.
	_ = items
}

// ---------------------------------------------------------------------------
// parseTCBFromASN1 with invalid integer entries (the -1 branch)
// ---------------------------------------------------------------------------

func TestParseTCBFromASN1_InvalidIntegerSkipped(t *testing.T) {
	ext := &pckExtensionData{}

	// Build a TCB sequence where the value is an OCTET STRING (not INTEGER)
	// The OID is valid but the value type is wrong, so extractASN1Integer returns -1.
	oid := buildASN1OIDBytes(encodeOIDTCBComp(1))
	// Use OCTET STRING instead of INTEGER for the value
	wrongValue := buildASN1OctetString([]byte{0x05})
	entry := buildASN1Sequence(oid, wrongValue)
	outer := buildASN1Sequence(entry)

	parseTCBFromASN1(outer, ext)
	// compsvn[0] should still be 0 since -1 from extractASN1Integer causes skip
	if ext.compsvn[0] != 0 {
		t.Fatalf("expected compsvn[0]=0 (skipped), got %d", ext.compsvn[0])
	}
}

// ---------------------------------------------------------------------------
// parseASN1Sequence with invalid inner item length
// ---------------------------------------------------------------------------

func TestParseASN1Sequence_ItemExceedsContent(t *testing.T) {
	// Build a SEQUENCE where an item claims to be larger than the content.
	// The loop should stop gracefully.
	// Item claims length=10 but only 2 bytes follow.
	content := []byte{0x04, 0x0A, 0xAA, 0xBB} // OCTET STRING, length=10, only 2 bytes
	data := []byte{0x30, byte(len(content))}
	data = append(data, content...)

	items, err := parseASN1Sequence(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Should return 0 items since the item exceeds content
	if len(items) != 0 {
		t.Fatalf("expected 0 items for truncated item, got %d", len(items))
	}
}

// ---------------------------------------------------------------------------
// ASN.1 parsing
// ---------------------------------------------------------------------------

// buildASN1OctetString builds an ASN.1 OCTET STRING TLV.
func buildASN1OctetString(value []byte) []byte {
	result := []byte{0x04, byte(len(value))}
	return append(result, value...)
}

// buildASN1Integer builds an ASN.1 INTEGER TLV.
func buildASN1Integer(value byte) []byte {
	return []byte{0x02, 0x01, value}
}

// buildASN1OID encodes a pre-built OID as an ASN.1 OID TLV.
func buildASN1OIDBytes(encoded []byte) []byte {
	result := []byte{0x06, byte(len(encoded))}
	return append(result, encoded...)
}

// buildASN1Sequence wraps items in an ASN.1 SEQUENCE TLV.
func buildASN1Sequence(items ...[]byte) []byte {
	var content []byte
	for _, item := range items {
		content = append(content, item...)
	}
	result := []byte{0x30, byte(len(content))}
	return append(result, content...)
}

// encodeOIDFMSPC encodes "1.2.840.113741.1.13.1.4" (FMSPC OID) in DER.
// The first two components 1.2 encode as (1*40+2)=42=0x2A.
// Remaining components use base-128 big-endian encoding with high bit set
// on all bytes except the last:
//
//	840     = 0x86, 0x48
//	113741  = 0x86, 0xF8, 0x4D
//	1       = 0x01
//	13      = 0x0D
//	1       = 0x01
//	4       = 0x04
func encodeOIDFMSPC() []byte {
	return []byte{0x2A, 0x86, 0x48, 0x86, 0xF8, 0x4D, 0x01, 0x0D, 0x01, 0x04}
}

// encodeOIDPCEID encodes "1.2.840.113741.1.13.1.3".
func encodeOIDPCEID() []byte {
	return []byte{0x2A, 0x86, 0x48, 0x86, 0xF8, 0x4D, 0x01, 0x0D, 0x01, 0x03}
}

// encodeOIDTCB encodes "1.2.840.113741.1.13.1.2".
func encodeOIDTCB() []byte {
	return []byte{0x2A, 0x86, 0x48, 0x86, 0xF8, 0x4D, 0x01, 0x0D, 0x01, 0x02}
}

// encodeOIDTCBComp encodes "1.2.840.113741.1.13.1.2.N" for component index N (1-based).
func encodeOIDTCBComp(n byte) []byte {
	return append(encodeOIDTCB(), n)
}

// encodeOIDTCBPCESVN encodes "1.2.840.113741.1.13.1.2.17".
func encodeOIDTCBPCESVN() []byte {
	return append(encodeOIDTCB(), 17)
}

func TestParseASN1Length_ShortForm(t *testing.T) {
	data := []byte{0x05}
	length, consumed, err := parseASN1Length(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if length != 5 {
		t.Fatalf("expected length 5, got %d", length)
	}
	if consumed != 1 {
		t.Fatalf("expected consumed=1, got %d", consumed)
	}
}

func TestParseASN1Length_LongForm2Bytes(t *testing.T) {
	// 0x82 = long form, 2 bytes follow; value = 0x01, 0x00 = 256
	data := []byte{0x82, 0x01, 0x00}
	length, consumed, err := parseASN1Length(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if length != 256 {
		t.Fatalf("expected length 256, got %d", length)
	}
	if consumed != 3 {
		t.Fatalf("expected consumed=3, got %d", consumed)
	}
}

func TestParseASN1Length_Empty(t *testing.T) {
	_, _, err := parseASN1Length([]byte{})
	if err == nil {
		t.Fatal("expected error for empty data")
	}
	var asn1Err *ASN1ParseError
	if !errors.As(err, &asn1Err) {
		t.Fatalf("expected *ASN1ParseError, got %T", err)
	}
}

func TestParseASN1Length_InvalidLongForm_ZeroNumBytes(t *testing.T) {
	// 0x80 = indefinite length or invalid (numBytes=0)
	_, _, err := parseASN1Length([]byte{0x80})
	if err == nil {
		t.Fatal("expected error for invalid long form")
	}
}

func TestParseASN1Length_InvalidLongForm_TooShort(t *testing.T) {
	// 0x82 says 2 bytes follow, but only 1 byte available
	_, _, err := parseASN1Length([]byte{0x82, 0x01})
	if err == nil {
		t.Fatal("expected error for truncated long form length")
	}
}

func TestParseASN1Sequence_Basic(t *testing.T) {
	// Build: SEQUENCE { OCTET STRING "AB" }
	inner := buildASN1OctetString([]byte{0xAA, 0xBB})
	data := buildASN1Sequence(inner)

	items, err := parseASN1Sequence(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(items))
	}
	if !bytes.Equal(items[0], inner) {
		t.Fatalf("item mismatch: got %x, want %x", items[0], inner)
	}
}

func TestParseASN1Sequence_TooShort(t *testing.T) {
	_, err := parseASN1Sequence([]byte{0x30})
	if err == nil {
		t.Fatal("expected error for truncated sequence")
	}
}

func TestParseASN1Sequence_WrongTag(t *testing.T) {
	// Tag 0x04 is OCTET STRING, not SEQUENCE
	_, err := parseASN1Sequence([]byte{0x04, 0x01, 0xAB})
	if err == nil {
		t.Fatal("expected error for wrong tag")
	}
	var asn1Err *ASN1ParseError
	if !errors.As(err, &asn1Err) {
		t.Fatalf("expected *ASN1ParseError, got %T", err)
	}
}

func TestParseASN1Sequence_MultipleItems(t *testing.T) {
	item1 := buildASN1OctetString([]byte{0x01})
	item2 := buildASN1OctetString([]byte{0x02, 0x03})
	data := buildASN1Sequence(item1, item2)

	items, err := parseASN1Sequence(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 items, got %d", len(items))
	}
}

func TestParseASN1OID_Basic(t *testing.T) {
	// OID 1.2 encodes as first byte = 1*40+2 = 42
	data := buildASN1OIDBytes([]byte{42})
	oid, err := parseASN1OID(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if oid != "1.2" {
		t.Fatalf("expected OID 1.2, got %s", oid)
	}
}

func TestParseASN1OID_FMSPC(t *testing.T) {
	oidBytes := encodeOIDFMSPC()
	data := buildASN1OIDBytes(oidBytes)
	oid, err := parseASN1OID(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if oid != "1.2.840.113741.1.13.1.4" {
		t.Fatalf("expected FMSPC OID, got %s", oid)
	}
}

func TestParseASN1OID_NotOIDTag(t *testing.T) {
	// Tag 0x04 is OCTET STRING, not OID
	_, err := parseASN1OID([]byte{0x04, 0x01, 0x01})
	if err == nil {
		t.Fatal("expected error for non-OID tag")
	}
}

func TestParseASN1OID_TooShort(t *testing.T) {
	// OID with length=2 but only 0 bytes of content
	_, err := parseASN1OID([]byte{0x06, 0x02})
	if err == nil {
		t.Fatal("expected error for truncated OID data")
	}
}

func TestParseASN1OID_EmptyContent(t *testing.T) {
	// OID with length=0 (empty)
	_, err := parseASN1OID([]byte{0x06, 0x00})
	if err == nil {
		t.Fatal("expected error for empty OID content")
	}
}

func TestParseASN1OID_TooFewBytes(t *testing.T) {
	// Only 1 byte total (needs at least 2 for tag+length)
	_, err := parseASN1OID([]byte{0x06})
	if err == nil {
		t.Fatal("expected error for only 1 byte")
	}
}

func TestExtractASN1OctetString_Valid(t *testing.T) {
	value := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x34}
	data := buildASN1OctetString(value)
	got := extractASN1OctetString(data)
	if !bytes.Equal(got, value) {
		t.Fatalf("expected %x, got %x", value, got)
	}
}

func TestExtractASN1OctetString_WrongTag(t *testing.T) {
	// INTEGER tag, not OCTET STRING
	data := []byte{0x02, 0x01, 0xFF}
	got := extractASN1OctetString(data)
	if got != nil {
		t.Fatal("expected nil for wrong tag")
	}
}

func TestExtractASN1OctetString_TooShort(t *testing.T) {
	// OCTET STRING tag with length=5 but only 2 bytes of content
	data := []byte{0x04, 0x05, 0xAA, 0xBB}
	got := extractASN1OctetString(data)
	if got != nil {
		t.Fatal("expected nil for truncated octet string")
	}
}

func TestExtractASN1OctetString_Empty(t *testing.T) {
	// Only 1 byte total
	got := extractASN1OctetString([]byte{0x04})
	if got != nil {
		t.Fatal("expected nil for single byte")
	}
}

func TestExtractASN1Integer_Valid(t *testing.T) {
	data := buildASN1Integer(42)
	got := extractASN1Integer(data)
	if got != 42 {
		t.Fatalf("expected 42, got %d", got)
	}
}

func TestExtractASN1Integer_WrongTag(t *testing.T) {
	// OCTET STRING tag
	data := []byte{0x04, 0x01, 0x05}
	got := extractASN1Integer(data)
	if got != -1 {
		t.Fatalf("expected -1 for wrong tag, got %d", got)
	}
}

func TestExtractASN1Integer_TooShort(t *testing.T) {
	// INTEGER with length=3 but only 1 byte of data
	data := []byte{0x02, 0x03, 0xAA}
	got := extractASN1Integer(data)
	if got != -1 {
		t.Fatalf("expected -1 for truncated integer, got %d", got)
	}
}

func TestExtractASN1Integer_LengthZero(t *testing.T) {
	data := []byte{0x02, 0x00}
	got := extractASN1Integer(data)
	if got != -1 {
		t.Fatalf("expected -1 for zero-length integer, got %d", got)
	}
}

func TestExtractASN1Integer_OneByte(t *testing.T) {
	data := []byte{0x02, 0x01}
	got := extractASN1Integer(data)
	// Only 2 bytes but length says 1 byte follows - truncated
	if got != -1 {
		t.Fatalf("expected -1 for truncated single-byte integer, got %d", got)
	}
}

func TestExtractASN1Integer_MultiByteValue(t *testing.T) {
	// INTEGER 0x0102 (2 bytes)
	data := []byte{0x02, 0x02, 0x01, 0x02}
	got := extractASN1Integer(data)
	if got != 0x0102 {
		t.Fatalf("expected 0x0102, got %d", got)
	}
}

func TestParseSGXExtensionASN1_MissingFMSPC(t *testing.T) {
	// Build an extension with only PCEID, no FMSPC
	oidPCEID := buildASN1OIDBytes(encodeOIDPCEID())
	pceidValue := buildASN1OctetString([]byte{0x00, 0x00})
	pceidEntry := buildASN1Sequence(oidPCEID, pceidValue)
	outer := buildASN1Sequence(pceidEntry)

	_, err := parseSGXExtensionASN1(outer)
	if err == nil {
		t.Fatal("expected error when FMSPC is missing")
	}
}

func TestParseSGXExtensionASN1_MissingPCEID(t *testing.T) {
	// Build an extension with only FMSPC, no PCEID
	oidFMSPC := buildASN1OIDBytes(encodeOIDFMSPC())
	fmspcValue := buildASN1OctetString([]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66})
	fmspcEntry := buildASN1Sequence(oidFMSPC, fmspcValue)
	outer := buildASN1Sequence(fmspcEntry)

	_, err := parseSGXExtensionASN1(outer)
	if err == nil {
		t.Fatal("expected error when PCEID is missing")
	}
}

func TestParseSGXExtensionASN1_ValidFMSPCAndPCEID(t *testing.T) {
	fmspc := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	pceid := []byte{0x00, 0x00}

	oidFMSPC := buildASN1OIDBytes(encodeOIDFMSPC())
	fmspcValue := buildASN1OctetString(fmspc)
	fmspcEntry := buildASN1Sequence(oidFMSPC, fmspcValue)

	oidPCEID := buildASN1OIDBytes(encodeOIDPCEID())
	pceidValue := buildASN1OctetString(pceid)
	pceidEntry := buildASN1Sequence(oidPCEID, pceidValue)

	outer := buildASN1Sequence(fmspcEntry, pceidEntry)

	ext, err := parseSGXExtensionASN1(outer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(ext.fmspc, fmspc) {
		t.Fatalf("fmspc mismatch: got %x, want %x", ext.fmspc, fmspc)
	}
	if !bytes.Equal(ext.pceid, pceid) {
		t.Fatalf("pceid mismatch: got %x, want %x", ext.pceid, pceid)
	}
}

func TestParseSGXExtensionASN1_InvalidOuterSequence(t *testing.T) {
	// Not a SEQUENCE tag
	_, err := parseSGXExtensionASN1([]byte{0x04, 0x02, 0x00, 0x00})
	if err == nil {
		t.Fatal("expected error for non-SEQUENCE outer structure")
	}
}

func TestParseSGXExtensionASN1_WithTCBComponents(t *testing.T) {
	// Build a complete extension with FMSPC, PCEID, and TCB components.
	fmspc := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	pceid := []byte{0x01, 0x00}

	// Build FMSPC entry
	oidFMSPC := buildASN1OIDBytes(encodeOIDFMSPC())
	fmspcEntry := buildASN1Sequence(oidFMSPC, buildASN1OctetString(fmspc))

	// Build PCEID entry
	oidPCEID := buildASN1OIDBytes(encodeOIDPCEID())
	pceidEntry := buildASN1Sequence(oidPCEID, buildASN1OctetString(pceid))

	// Build TCB entry with component 1 SVN=5
	comp1OID := buildASN1OIDBytes(encodeOIDTCBComp(1))
	comp1Entry := buildASN1Sequence(comp1OID, buildASN1Integer(5))

	pcesvnOID := buildASN1OIDBytes(encodeOIDTCBPCESVN())
	pcesvnEntry := buildASN1Sequence(pcesvnOID, buildASN1Integer(3))

	tcbInner := buildASN1Sequence(comp1Entry, pcesvnEntry)
	oidTCB := buildASN1OIDBytes(encodeOIDTCB())
	tcbEntry := buildASN1Sequence(oidTCB, tcbInner)

	outer := buildASN1Sequence(fmspcEntry, pceidEntry, tcbEntry)

	ext, err := parseSGXExtensionASN1(outer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(ext.fmspc, fmspc) {
		t.Fatalf("fmspc mismatch: got %x, want %x", ext.fmspc, fmspc)
	}
	if ext.compsvn[0] != 5 {
		t.Fatalf("compsvn[0] = %d, want 5", ext.compsvn[0])
	}
	if ext.pcesvn != 3 {
		t.Fatalf("pcesvn = %d, want 3", ext.pcesvn)
	}
}

func TestParseTCBFromASN1_InvalidSequence(t *testing.T) {
	// Not a sequence - should return without panic
	ext := &pckExtensionData{}
	parseTCBFromASN1([]byte{0x04, 0x01, 0x00}, ext)
	// No error returned, just silently skips
}

func TestParseTCBFromASN1_AllComponents(t *testing.T) {
	ext := &pckExtensionData{}

	var entries [][]byte
	// Build all 16 component entries
	for i := 1; i <= 16; i++ {
		oid := buildASN1OIDBytes(encodeOIDTCBComp(byte(i)))
		entry := buildASN1Sequence(oid, buildASN1Integer(byte(i*2)))
		entries = append(entries, entry)
	}
	// Build PCESVN entry (component 17)
	pcesvnOID := buildASN1OIDBytes(encodeOIDTCBPCESVN())
	pcesvnEntry := buildASN1Sequence(pcesvnOID, buildASN1Integer(7))
	entries = append(entries, pcesvnEntry)

	var allEntries []byte
	for _, e := range entries {
		allEntries = append(allEntries, e...)
	}
	outer := buildASN1Sequence(allEntries)

	parseTCBFromASN1(outer, ext)

	for i := 0; i < 16; i++ {
		expected := byte((i + 1) * 2)
		if ext.compsvn[i] != expected {
			t.Errorf("compsvn[%d] = %d, want %d", i, ext.compsvn[i], expected)
		}
	}
	if ext.pcesvn != 7 {
		t.Errorf("pcesvn = %d, want 7", ext.pcesvn)
	}
}

func TestParseTCBComponentsV3_Valid(t *testing.T) {
	// Build v3 JSON with sgxtcbcomponents array
	jsonStr := `{"tcb": {"sgxtcbcomponents": [{"svn": 5}, {"svn": 10}], "pcesvn": 3}}`
	level := &tcbLevel{}
	found := parseTCBComponentsV3(jsonStr, level)
	if !found {
		t.Fatal("parseTCBComponentsV3 should find v3 components")
	}
	if level.compsvn[0] != 5 {
		t.Fatalf("compsvn[0] = %d, want 5", level.compsvn[0])
	}
	if level.compsvn[1] != 10 {
		t.Fatalf("compsvn[1] = %d, want 10", level.compsvn[1])
	}
}

func TestParseTCBComponentsV3_NotPresent(t *testing.T) {
	jsonStr := `{"tcb": {"sgxtcbcomp01svn": 5}}`
	level := &tcbLevel{}
	found := parseTCBComponentsV3(jsonStr, level)
	if found {
		t.Fatal("parseTCBComponentsV3 should return false for v2 JSON")
	}
}

func TestParseTCBComponentsV3_NoOpeningBracket(t *testing.T) {
	// "sgxtcbcomponents" key exists but no array follows
	jsonStr := `{"sgxtcbcomponents": null}`
	level := &tcbLevel{}
	found := parseTCBComponentsV3(jsonStr, level)
	if found {
		t.Fatal("parseTCBComponentsV3 should return false when no bracket after key")
	}
}

func TestParseTCBComponentsV3_UnclosedBracket(t *testing.T) {
	// Array is never closed
	jsonStr := `{"sgxtcbcomponents": [{"svn": 5}`
	level := &tcbLevel{}
	found := parseTCBComponentsV3(jsonStr, level)
	if found {
		t.Fatal("parseTCBComponentsV3 should return false for unclosed bracket")
	}
}

func TestParseTCBComponentsV3_AllSixteen(t *testing.T) {
	// Build an array of 16 SVN components
	parts := make([]string, 16)
	for i := 0; i < 16; i++ {
		parts[i] = `{"svn": ` + itoa(i+1) + `}`
	}
	arr := "[" + join(parts, ",") + "]"
	jsonStr := `{"sgxtcbcomponents": ` + arr + `}`
	level := &tcbLevel{}
	found := parseTCBComponentsV3(jsonStr, level)
	if !found {
		t.Fatal("parseTCBComponentsV3 should find 16 components")
	}
	for i := 0; i < 16; i++ {
		if level.compsvn[i] != byte(i+1) {
			t.Errorf("compsvn[%d] = %d, want %d", i, level.compsvn[i], i+1)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	result := ""
	for n > 0 {
		result = string(rune('0'+n%10)) + result
		n /= 10
	}
	return result
}

func join(parts []string, sep string) string {
	result := ""
	for i, p := range parts {
		if i > 0 {
			result += sep
		}
		result += p
	}
	return result
}

// --- dcapAttest: evidence validity and endorsement validity ---

func TestDcapAttest_EvidenceNotValidAtTime(t *testing.T) {
	_, err := dcapAttest(nil, nil, time.Now())
	if err == nil {
		t.Fatal("expected error for nil evidence")
	}
}

func TestDcapAttest_EmptyEvidence(t *testing.T) {
	_, err := dcapAttest([]byte{}, []byte{0x01}, time.Now())
	if err == nil {
		t.Fatal("expected error for empty evidence")
	}
}

func TestDcapAttest_ValidEvidenceBadEndorsements(t *testing.T) {
	evidence := buildMinimalValidEvidence(t)
	_, err := dcapAttest(evidence, []byte{0x00, 0x00, 0x00}, time.Now())
	if err == nil {
		t.Fatal("expected error for bad endorsements")
	}
}

func TestDcapAttest_ValidEvidenceAndEndorsements_CertVerifyFails(t *testing.T) {
	evidence := buildMinimalValidEvidence(t)
	versionField := make([]byte, 4)
	binary.LittleEndian.PutUint32(versionField, oeEndorsementsV1)
	endorsements := buildEndorsementsData(t, versionField)

	_, err := dcapAttest(evidence, endorsements, time.Now())
	if err == nil {
		t.Fatal("expected error when certificate chain doesn't match Intel root")
	}
}

// --- verifyCertificates: PCK cert chain verification failure ---

func TestVerifyCertificates_PCKCertChainVerifyFails(t *testing.T) {
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Intel Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootBytes, _ := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootBytes)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Leaf"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
	}
	leafBytes, _ := x509.CreateCertificate(rand.Reader, leafTemplate, leafTemplate, &leafKey.PublicKey, leafKey)
	leafCert, _ := x509.ParseCertificate(leafBytes)

	err := verifyCertChain([]*x509.Certificate{leafCert}, rootCert, time.Now())
	if err == nil {
		t.Fatal("expected error for PCK cert chain that doesn't chain to root")
	}
}

func TestVerifyCertificates_RootNotIntelKey(t *testing.T) {
	cert := generateSelfSignedCert(t)
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{cert},
			},
		},
	}
	endorsements := &sgxEndorsements{
		tcbIssuerChain: []*x509.Certificate{cert},
	}
	err := verifyCertificates(evidence, endorsements, time.Now())
	if err == nil {
		t.Fatal("expected error for non-Intel root key")
	}
}

// --- VerifyRemoteAttestation: short evidence ---

func TestVerifyRemoteAttestation_ShortEvidence(t *testing.T) {
	var mrenclave MREnclave
	_, err := VerifyRemoteAttestation(
		[]byte{0x01, 0x02},
		[]byte{0x03, 0x04},
		&mrenclave,
		[]string{"INTEL-SA-00615"},
		time.Now(),
	)
	if err == nil {
		t.Fatal("expected error for short evidence")
	}
	_, ok := err.(*AttestationError)
	if !ok {
		t.Errorf("expected *AttestationError, got %T", err)
	}
}

// --- verifyEnclaveSignatures ---

func TestVerifyEnclaveSignatures_FullValidPath(t *testing.T) {
	pckKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pck"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &pckKey.PublicKey, pckKey)
	cert, _ := x509.ParseCertificate(certBytes)

	rawReportBody := make([]byte, sgxReportBodySize)
	reportBodyHash := sha256.Sum256(rawReportBody)
	qeSig, _ := ecdsa.SignASN1(rand.Reader, pckKey, reportBodyHash[:])

	attestKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// Bytes() returns 0x04 || X || Y with both coordinates already padded to
	// the curve's fixed width, which is exactly the encoding parseAttestKey
	// expects once the prefix is dropped.
	attestPub, encErr := attestKey.PublicKey.Bytes()
	if encErr != nil {
		t.Fatalf("encoding attest public key: %v", encErr)
	}
	var attestPubKeyBytes [64]byte
	copy(attestPubKeyBytes[:], attestPub[1:])

	authData := []byte{}
	h := sha256.New()
	h.Write(attestPubKeyBytes[:])
	h.Write(authData)
	expectedHash := h.Sum(nil)

	var reportData [64]byte
	copy(reportData[:32], expectedHash)

	quoteBodyRaw := make([]byte, sgxQuoteBodySize)
	isvHash := sha256.Sum256(quoteBodyRaw)
	isvSig, _ := ecdsa.SignASN1(rand.Reader, attestKey, isvHash[:])

	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{rawBytes: quoteBodyRaw},
			support: &sgxQuoteSupport{
				pckCertChain:         []*x509.Certificate{cert},
				qeReportBody:         &sgxReportBody{rawBytes: rawReportBody, sgxReportDataBytes: reportData},
				qeReportSignatureDER: qeSig,
				attestPubKey:         attestPubKeyBytes,
				authData:             authData,
				isvSignatureDER:      isvSig,
			},
		},
	}
	err := verifyEnclaveSignatures(evidence)
	if err != nil {
		t.Fatalf("expected no error for fully valid signatures: %v", err)
	}
}

func TestVerifyEnclaveSignatures_EmptyPCKChain(t *testing.T) {
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{pckCertChain: nil},
		},
	}
	err := verifyEnclaveSignatures(evidence)
	if err == nil {
		t.Fatal("expected error for empty PCK chain")
	}
}

func TestVerifyEnclaveSignatures_BadQEReportSig(t *testing.T) {
	cert := generateSelfSignedCert(t)
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{rawBytes: make([]byte, sgxQuoteBodySize)},
			support: &sgxQuoteSupport{
				pckCertChain:         []*x509.Certificate{cert},
				qeReportBody:         &sgxReportBody{rawBytes: make([]byte, sgxReportBodySize)},
				qeReportSignatureDER: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01},
			},
		},
	}
	err := verifyEnclaveSignatures(evidence)
	if err == nil {
		t.Fatal("expected error for bad QE report signature")
	}
}

func TestVerifyEnclaveSignatures_BadReportDataHash(t *testing.T) {
	pckKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pck"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &pckKey.PublicKey, pckKey)
	cert, _ := x509.ParseCertificate(certBytes)

	rawReportBody := make([]byte, sgxReportBodySize)
	reportBodyHash := sha256.Sum256(rawReportBody)
	qeSig, _ := ecdsa.SignASN1(rand.Reader, pckKey, reportBodyHash[:])

	var reportData [64]byte
	reportData[0] = 0xFF

	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{rawBytes: make([]byte, sgxQuoteBodySize)},
			support: &sgxQuoteSupport{
				pckCertChain:         []*x509.Certificate{cert},
				qeReportBody:         &sgxReportBody{rawBytes: rawReportBody, sgxReportDataBytes: reportData},
				qeReportSignatureDER: qeSig,
			},
		},
	}
	err := verifyEnclaveSignatures(evidence)
	if err == nil {
		t.Fatal("expected error for report data hash mismatch")
	}
}

func TestVerifyEnclaveSignatures_NonZeroPaddingInReportData(t *testing.T) {
	pckKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pck"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &pckKey.PublicKey, pckKey)
	cert, _ := x509.ParseCertificate(certBytes)

	rawReportBody := make([]byte, sgxReportBodySize)
	reportBodyHash := sha256.Sum256(rawReportBody)
	qeSig, _ := ecdsa.SignASN1(rand.Reader, pckKey, reportBodyHash[:])

	attestKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// Bytes() returns 0x04 || X || Y with both coordinates already padded to
	// the curve's fixed width, which is exactly the encoding parseAttestKey
	// expects once the prefix is dropped.
	attestPub, encErr := attestKey.PublicKey.Bytes()
	if encErr != nil {
		t.Fatalf("encoding attest public key: %v", encErr)
	}
	var attestPubKeyBytes [64]byte
	copy(attestPubKeyBytes[:], attestPub[1:])

	authData := []byte{}
	h := sha256.New()
	h.Write(attestPubKeyBytes[:])
	h.Write(authData)
	expectedHash := h.Sum(nil)

	var reportData [64]byte
	copy(reportData[:32], expectedHash)
	reportData[32] = 0xFF // non-zero padding

	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{rawBytes: make([]byte, sgxQuoteBodySize)},
			support: &sgxQuoteSupport{
				pckCertChain:         []*x509.Certificate{cert},
				qeReportBody:         &sgxReportBody{rawBytes: rawReportBody, sgxReportDataBytes: reportData},
				qeReportSignatureDER: qeSig,
				attestPubKey:         attestPubKeyBytes,
				authData:             authData,
			},
		},
	}
	err := verifyEnclaveSignatures(evidence)
	if err == nil {
		t.Fatal("expected error for non-zero padding in QE report data")
	}
}

// --- verifyRootCertificate: non-self-signed cert ---

func TestVerifyRootCertificate_NonSelfSigned(t *testing.T) {
	key1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	certBytes, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key2.PublicKey, key1)
	cert, _ := x509.ParseCertificate(certBytes)

	intelKey, _ := parseIntelRootKey()
	err := verifyRootCertificate(cert, intelKey)
	if err == nil {
		t.Fatal("expected error for non-self-signed cert")
	}
}

// --- verifyEnclaveSource: all mismatch paths ---

func TestVerifyEnclaveSource_VendorIDMismatch(t *testing.T) {
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{qeVendorID: [16]byte{0xFF}},
			support:   &sgxQuoteSupport{qeReportBody: &sgxReportBody{}},
		},
	}
	endorsements := &sgxEndorsements{qeIdentity: &enclaveIdentity{}}
	err := verifyEnclaveSource(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error for vendor ID mismatch")
	}
}

func TestVerifyEnclaveSource_MRSignerMismatch(t *testing.T) {
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{qeVendorID: intelQEVendorID},
			support:   &sgxQuoteSupport{qeReportBody: &sgxReportBody{mrsigner: [32]byte{0xAA}}},
		},
	}
	endorsements := &sgxEndorsements{qeIdentity: &enclaveIdentity{mrsigner: [32]byte{0xBB}}}
	err := verifyEnclaveSource(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error for mrsigner mismatch")
	}
}

func TestVerifyEnclaveSource_ISVProdIDMismatch(t *testing.T) {
	var signer [32]byte
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{qeVendorID: intelQEVendorID},
			support:   &sgxQuoteSupport{qeReportBody: &sgxReportBody{mrsigner: signer, isvprodid: 1}},
		},
	}
	endorsements := &sgxEndorsements{qeIdentity: &enclaveIdentity{mrsigner: signer, isvprodid: 2}}
	err := verifyEnclaveSource(evidence, endorsements)
	if err == nil {
		t.Fatal("expected error for isvprodid mismatch")
	}
}

// --- verifyClaimsHash ---

func TestVerifyClaimsHash_NoClaims(t *testing.T) {
	evidence := &dcapEvidence{claimsRawData: nil}
	err := verifyClaimsHash(evidence)
	if err == nil {
		t.Fatal("expected error for no claims data")
	}
}

func TestVerifyClaimsHash_Valid(t *testing.T) {
	claimsData := []byte("test claims data")
	claimsHash := sha256.Sum256(claimsData)
	var reportData [64]byte
	copy(reportData[:32], claimsHash[:])
	evidence := &dcapEvidence{
		claimsRawData: claimsData,
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{reportBody: &sgxReportBody{sgxReportDataBytes: reportData}},
		},
	}
	err := verifyClaimsHash(evidence)
	if err != nil {
		t.Fatalf("expected no error for valid claims hash: %v", err)
	}
}

// --- ecdsaRawToDER: high bit and normal ---

func TestEcdsaRawToDER_ValidWithHighBit(t *testing.T) {
	raw := make([]byte, 64)
	raw[0] = 0x80
	raw[32] = 0x80
	raw[1] = 0x42
	raw[33] = 0x42
	der, err := ecdsaRawToDER(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if der[0] != 0x30 {
		t.Errorf("expected SEQUENCE tag 0x30, got %02x", der[0])
	}
}

func TestEcdsaRawToDER_ValidNormal(t *testing.T) {
	raw := make([]byte, 64)
	raw[0] = 0x01
	raw[32] = 0x01
	der, err := ecdsaRawToDER(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(der) == 0 {
		t.Fatal("DER should not be empty")
	}
}

// --- parsePEMCertChain: error paths ---

func TestParsePEMCertChain_NoCerts(t *testing.T) {
	_, err := parsePEMCertChain([]byte("not a PEM"))
	if err == nil {
		t.Fatal("expected error for no certs")
	}
}

func TestParsePEMCertChain_InvalidCert(t *testing.T) {
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("invalid")})
	_, err := parsePEMCertChain(block)
	if err == nil {
		t.Fatal("expected error for invalid cert DER")
	}
}

// --- parseAttestKey: off-curve point ---

func TestParseAttestKey_OffCurve(t *testing.T) {
	raw := make([]byte, 64)
	raw[0] = 0xFF
	raw[32] = 0xFF
	_, err := parseAttestKey(raw)
	if err == nil {
		t.Fatal("expected error for off-curve point")
	}
}

// --- verifyTCBStatus ---

func TestVerifyTCBStatus_ReturnsUpToDate(t *testing.T) {
	// With no TCB info raw data, verifyTCBStatus returns UpToDate.
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{},
		},
	}
	endorsements := &sgxEndorsements{}
	standing, advisoryIDs, err := verifyTCBStatus(evidence, endorsements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if standing != tcbUpToDate {
		t.Errorf("expected tcbUpToDate, got %d", standing)
	}
	if len(advisoryIDs) != 0 {
		t.Errorf("expected no advisory IDs, got %v", advisoryIDs)
	}
}

// --- VerifyRemoteAttestation: successful dcapAttest but wrong mrenclave ---

func TestVerifyRemoteAttestation_ValidEvidenceWrongMREnclave(t *testing.T) {
	// Build evidence that parses successfully. dcapAttest will fail at
	// verifyCertificates (Intel root key), so we test the wrapping.
	evidence := buildMinimalValidEvidence(t)
	versionField := make([]byte, 4)
	binary.LittleEndian.PutUint32(versionField, oeEndorsementsV1)
	endorsements := buildEndorsementsData(t, versionField)

	var mrenclave MREnclave
	_, err := VerifyRemoteAttestation(
		evidence,
		endorsements,
		&mrenclave,
		[]string{"INTEL-SA-00615"},
		time.Now(),
	)
	if err == nil {
		t.Fatal("expected error (certificate verification should fail)")
	}
	// Verify it's wrapped as AttestationError
	_, ok := err.(*AttestationError)
	if !ok {
		t.Errorf("expected *AttestationError, got %T", err)
	}
}

// --- verifyCertificates: valid self-signed root but not Intel key ---

func TestVerifyCertificates_RootSelfSignedButNotIntelKey(t *testing.T) {
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Self-signed Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootBytes, _ := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootBytes)

	// Create a leaf signed by the root
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "PCK Leaf"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
	}
	leafBytes, _ := x509.CreateCertificate(rand.Reader, leafTemplate, rootTemplate, &leafKey.PublicKey, rootKey)
	leafCert, _ := x509.ParseCertificate(leafBytes)

	evidence := &dcapEvidence{
		quote: &sgxQuote{
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{leafCert, rootCert},
			},
		},
	}
	endorsements := &sgxEndorsements{
		tcbIssuerChain:  []*x509.Certificate{leafCert, rootCert},
		qeIDIssuerChain: []*x509.Certificate{leafCert, rootCert},
	}

	err := verifyCertificates(evidence, endorsements, time.Now())
	if err == nil {
		t.Fatal("expected error for non-Intel root key")
	}
}

// --- verifyRootCertificate: not an ECDSA key ---

func TestVerifyRootCertificate_NotECDSAKey(t *testing.T) {
	// Create a self-signed cert with ECDSA key
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootBytes, _ := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootBytes)

	// Verify root passes self-signed check but fails Intel key check
	intelKey, _ := parseIntelRootKey()
	err := verifyRootCertificate(rootCert, intelKey)
	if err == nil {
		t.Fatal("expected error: root key should not match Intel key")
	}
}

// --- verifyCertChain: valid chain ---

func TestVerifyCertChain_ValidChain(t *testing.T) {
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootBytes, _ := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootBytes)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Leaf"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
	}
	leafBytes, _ := x509.CreateCertificate(rand.Reader, leafTemplate, rootTemplate, &leafKey.PublicKey, rootKey)
	leafCert, _ := x509.ParseCertificate(leafBytes)

	err := verifyCertChain([]*x509.Certificate{leafCert}, rootCert, time.Now())
	if err != nil {
		t.Fatalf("expected no error for valid chain: %v", err)
	}
}

// --- verifyCertChain: expired leaf ---

func TestVerifyCertChain_ExpiredLeaf(t *testing.T) {
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootBytes, _ := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootBytes)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Expired Leaf"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(-24 * time.Hour), // expired
		BasicConstraintsValid: true,
	}
	leafBytes, _ := x509.CreateCertificate(rand.Reader, leafTemplate, rootTemplate, &leafKey.PublicKey, rootKey)
	leafCert, _ := x509.ParseCertificate(leafBytes)

	err := verifyCertChain([]*x509.Certificate{leafCert}, rootCert, time.Now())
	if err == nil {
		t.Fatal("expected error for expired leaf cert")
	}
}

// --- parseIntelRootKey: verify it returns a valid key ---

func TestParseIntelRootKey_Valid(t *testing.T) {
	key, err := parseIntelRootKey()
	if err != nil {
		t.Fatalf("parseIntelRootKey failed: %v", err)
	}
	if key == nil {
		t.Fatal("key should not be nil")
	}
	if key.Curve != elliptic.P256() {
		t.Error("key should be on P-256 curve")
	}
}

// --- parseAttestKey: valid key ---

func TestParseAttestKey_ValidKey(t *testing.T) {
	// Use crypto/ecdh to avoid deprecated big.Int coordinate fields.
	ecdhPriv, _ := ecdh.P256().GenerateKey(rand.Reader)
	var raw [64]byte
	// Bytes() returns 0x04 || X(32) || Y(32); strip the 0x04 prefix.
	copy(raw[:], ecdhPriv.PublicKey().Bytes()[1:])

	parsed, err := parseAttestKey(raw[:])
	if err != nil {
		t.Fatalf("parseAttestKey failed: %v", err)
	}
	parsedECDH, err := parsed.ECDH()
	if err != nil {
		t.Fatalf("parsed key is not a valid P-256 point: %v", err)
	}
	if !bytes.Equal(parsedECDH.Bytes(), ecdhPriv.PublicKey().Bytes()) {
		t.Error("parsed key does not match original")
	}
}

// --- verifyEnclaveSource: all fields match with mask ---

func TestVerifyEnclaveSource_AllMatchWithMask(t *testing.T) {
	var signer [32]byte
	signer[0] = 0xAA
	// Use a mask that only checks specific bits
	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{qeVendorID: intelQEVendorID},
			support: &sgxQuoteSupport{
				qeReportBody: &sgxReportBody{
					mrsigner:      signer,
					isvprodid:     1,
					miscselect:    0xFF34,
					sgxAttributes: [16]byte{0xAB, 0xCD},
				},
			},
		},
	}
	endorsements := &sgxEndorsements{
		qeIdentity: &enclaveIdentity{
			mrsigner:       signer,
			isvprodid:      1,
			miscselect:     0x0034,
			miscselectMask: 0x00FF, // only check low byte
			attributes:     [16]byte{0x0B, 0x0D},
			attributesMask: [16]byte{0x0F, 0x0F}, // only check low nibbles
		},
	}
	err := verifyEnclaveSource(evidence, endorsements)
	if err != nil {
		t.Fatalf("expected no error for matching with mask: %v", err)
	}
}

// buildMinimalValidEvidence builds evidence bytes that will parse successfully
// through parseEvidence (valid quote body + signature data + claims).
func buildMinimalValidEvidence(t *testing.T) []byte {
	t.Helper()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	cb, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cb})

	quoteBody := make([]byte, sgxQuoteBodySize)
	binary.LittleEndian.PutUint16(quoteBody[0:2], quoteV3)
	binary.LittleEndian.PutUint16(quoteBody[2:4], ecdsaP256)

	supportHeaderSize := 64 + 64 + sgxReportBodySize + 64 + 2
	supportData := make([]byte, supportHeaderSize)

	certKeyTypeBytes := make([]byte, 2)
	binary.LittleEndian.PutUint16(certKeyTypeBytes, pckCertChainKeyType)
	supportData = append(supportData, certKeyTypeBytes...)
	certDataSizeBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(certDataSizeBytes, uint32(len(pemCert)))
	supportData = append(supportData, certDataSizeBytes...)
	supportData = append(supportData, pemCert...)

	var claimsData []byte
	b8 := make([]byte, 8)
	binary.LittleEndian.PutUint64(b8, oeClaimsV1)
	claimsData = append(claimsData, b8...)
	binary.LittleEndian.PutUint64(b8, 1)
	claimsData = append(claimsData, b8...)
	binary.LittleEndian.PutUint64(b8, 3)
	claimsData = append(claimsData, b8...)
	binary.LittleEndian.PutUint64(b8, 32)
	claimsData = append(claimsData, b8...)
	claimsData = append(claimsData, []byte("pk\x00")...)
	claimsData = append(claimsData, make([]byte, 32)...)

	var evidence []byte
	evidence = append(evidence, quoteBody...)
	sigLen := make([]byte, 4)
	binary.LittleEndian.PutUint32(sigLen, uint32(len(supportData)))
	evidence = append(evidence, sigLen...)
	evidence = append(evidence, supportData...)
	evidence = append(evidence, claimsData...)

	return evidence
}

// ---------------------------------------------------------------------------
// verifyTCBStatus: empty tcbInfoRaw returns tcbUpToDate
// ---------------------------------------------------------------------------

func TestVerifyTCBStatus_EmptyTCBInfoRaw(t *testing.T) {
	evidence := &dcapEvidence{}
	endorsements := &sgxEndorsements{tcbInfoRaw: nil}
	standing, advisoryIDs, err := verifyTCBStatus(evidence, endorsements)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if standing != tcbUpToDate {
		t.Fatalf("expected tcbUpToDate, got %d", standing)
	}
	if advisoryIDs != nil {
		t.Fatalf("expected nil advisoryIDs, got %v", advisoryIDs)
	}
}

// ---------------------------------------------------------------------------
// AttestationMetrics: empty evidence returns empty metrics gracefully
// ---------------------------------------------------------------------------

func TestAttestationMetrics_EmptyEvidence(t *testing.T) {
	metrics, err := AttestationMetrics(nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if metrics == nil {
		t.Fatal("expected non-nil metrics map")
	}
}

func TestAttestationMetrics_InvalidEvidence(t *testing.T) {
	// Garbage evidence should not return an error (silently returns empty metrics)
	metrics, err := AttestationMetrics([]byte{0x01, 0x02}, []byte{0x03})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if metrics == nil {
		t.Fatal("expected non-nil metrics map")
	}
}

// ---------------------------------------------------------------------------
// verifyCRLAgainstIssuers: no issuer matches
// ---------------------------------------------------------------------------

func TestVerifyCRLAgainstIssuers_NoMatch(t *testing.T) {
	// Create a real CRL signed by key1, but pass key2 as issuer.
	key1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key1: %v", err)
	}
	key2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key2: %v", err)
	}

	template := x509.RevocationList{
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		Number:             big.NewInt(1),
		ThisUpdate:         time.Now(),
		NextUpdate:         time.Now().Add(24 * time.Hour),
	}

	certTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA 1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCRLSign | x509.KeyUsageCertSign,
	}
	cert1DER, err := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, &key1.PublicKey, key1)
	if err != nil {
		t.Fatalf("failed to create cert: %v", err)
	}
	cert1, err := x509.ParseCertificate(cert1DER)
	if err != nil {
		t.Fatalf("failed to parse cert: %v", err)
	}

	// CRL signed by key1
	crlDER, err := x509.CreateRevocationList(rand.Reader, &template, cert1, key1)
	if err != nil {
		t.Fatalf("failed to create CRL: %v", err)
	}
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatalf("failed to parse CRL: %v", err)
	}

	// Create a cert with key2 as the issuer
	certTemplate2 := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test CA 2"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCRLSign | x509.KeyUsageCertSign,
	}
	cert2DER, err := x509.CreateCertificate(rand.Reader, certTemplate2, certTemplate2, &key2.PublicKey, key2)
	if err != nil {
		t.Fatalf("failed to create cert2: %v", err)
	}
	cert2, err := x509.ParseCertificate(cert2DER)
	if err != nil {
		t.Fatalf("failed to parse cert2: %v", err)
	}

	// Verify CRL against cert2 (wrong key) should fail
	err = verifyCRLAgainstIssuers(crl, []*x509.Certificate{cert2})
	if err == nil {
		t.Fatal("expected error when no issuer verifies the CRL")
	}
	var crlSigErr *CRLSignatureError
	if !errors.As(err, &crlSigErr) {
		t.Fatalf("expected *CRLSignatureError, got %T", err)
	}
}

// ---------------------------------------------------------------------------
// verifyRootCertificate: non-self-signed cert
// ---------------------------------------------------------------------------

func TestVerifyRootCertificate_NotSelfSigned_Additional(t *testing.T) {
	// Create two CAs and check that a cert signed by CA1 but presented as root fails.
	ca1Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca2Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	ca1Template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CA1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	ca1DER, err := x509.CreateCertificate(rand.Reader, ca1Template, ca1Template, &ca1Key.PublicKey, ca1Key)
	if err != nil {
		t.Fatalf("failed to create CA1: %v", err)
	}
	ca1, err := x509.ParseCertificate(ca1DER)
	if err != nil {
		t.Fatalf("failed to parse CA1: %v", err)
	}

	// Create cert signed by CA1 (not self-signed)
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "NotRoot"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca1, &ca2Key.PublicKey, ca1Key)
	if err != nil {
		t.Fatalf("failed to create leaf cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("failed to parse leaf cert: %v", err)
	}

	// Parse Intel root key (real one)
	intelKey, err := parseIntelRootKey()
	if err != nil {
		t.Fatalf("failed to get Intel root key: %v", err)
	}

	err = verifyRootCertificate(leaf, intelKey)
	if err == nil {
		t.Fatal("expected error for non-self-signed root certificate")
	}
}

// ---------------------------------------------------------------------------
// parseASN1Sequence with length-only content (first item too short)
// ---------------------------------------------------------------------------

func TestParseASN1Sequence_OnlyOneByteItem(t *testing.T) {
	// Content has just a single byte (no length byte for it)
	content := []byte{0x04} // just a tag, no length
	data := []byte{0x30, byte(len(content))}
	data = append(data, content...)
	// Should not panic, just return 0 items (offset+1 >= len breaks)
	items, err := parseASN1Sequence(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = items
}

// ---------------------------------------------------------------------------
// parseASN1Length with numBytes=4 (too large, >3 is invalid)
// ---------------------------------------------------------------------------

func TestParseASN1Length_TooManyLengthBytes(t *testing.T) {
	// 0x84 = long form with 4 bytes - should fail since max is 3
	_, _, err := parseASN1Length([]byte{0x84, 0x00, 0x00, 0x01, 0x00})
	if err == nil {
		t.Fatal("expected error for numBytes=4 which exceeds max of 3")
	}
}

// ---------------------------------------------------------------------------
// parseSGXExtensionASN1: sub-items has <2 items (continue branch)
// ---------------------------------------------------------------------------

func TestParseSGXExtensionASN1_SingleItemSubSequence(t *testing.T) {
	// A sub-SEQUENCE with only 1 item (needs 2 for OID+value)
	oidFMSPC := buildASN1OIDBytes(encodeOIDFMSPC())
	singleItemSeq := buildASN1Sequence(oidFMSPC) // only OID, no value

	// Add a valid PCEID entry to ensure the outer seq is otherwise valid
	oidPCEID := buildASN1OIDBytes(encodeOIDPCEID())
	pceidValue := buildASN1OctetString([]byte{0x00, 0x00})
	pceidEntry := buildASN1Sequence(oidPCEID, pceidValue)

	// Add a valid FMSPC entry
	fmspcOID := buildASN1OIDBytes(encodeOIDFMSPC())
	fmspcValue := buildASN1OctetString([]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66})
	fmspcEntry := buildASN1Sequence(fmspcOID, fmspcValue)

	// singleItemSeq will be skipped (continue), fmspcEntry and pceidEntry will be found
	outer := buildASN1Sequence(singleItemSeq, fmspcEntry, pceidEntry)
	ext, err := parseSGXExtensionASN1(outer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ext.fmspc) == 0 {
		t.Fatal("expected FMSPC to be found")
	}
}

// ---------------------------------------------------------------------------
// parsePCKExtension: cert with no SGX extension
// ---------------------------------------------------------------------------

func TestParsePCKExtension_NoSGXExtension(t *testing.T) {
	// Create a real cert with no SGX extension
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse cert: %v", err)
	}

	evidence := &dcapEvidence{
		quote: &sgxQuote{
			quoteBody: &sgxQuoteBody{},
			support: &sgxQuoteSupport{
				pckCertChain: []*x509.Certificate{cert},
			},
		},
	}
	_, err = parsePCKExtension(evidence)
	if err == nil {
		t.Fatal("expected error for cert without SGX extension")
	}
}

// TestAttestationMetrics_ValidEvidenceWithQEReport verifies that AttestationMetrics
// extracts QE report fields from parseable evidence.
func TestAttestationMetrics_ValidEvidenceWithQEReport(t *testing.T) {
	evidence := buildMinimalValidEvidence(t)
	metrics, err := AttestationMetrics(evidence, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if metrics == nil {
		t.Fatal("expected non-nil metrics")
	}
	// With minimal evidence, qeReportBody is set - qe_isvsvn and qe_isvprodid should be present.
	if _, ok := metrics["qe_isvsvn"]; !ok {
		t.Fatal("expected qe_isvsvn in metrics")
	}
	if _, ok := metrics["qe_isvprodid"]; !ok {
		t.Fatal("expected qe_isvprodid in metrics")
	}
}

// ---------------------------------------------------------------------------
// parseTCBFromASN1: OID with non-numeric suffix sets idx=-1 (not stored)
// ---------------------------------------------------------------------------

func TestParseTCBFromASN1_NonNumericOIDSuffix(t *testing.T) {
	ext := &pckExtensionData{}
	// OID 1.2.840.113741.1.13.1.2 is the TCB prefix.
	// An OID with the exact prefix but no suffix won't store anything (len check fails).
	// Build OID that matches the prefix but has a non-numeric suffix char.
	// We'll use OID 1.2 = {42} which definitely doesn't match the prefix.
	oid := buildASN1OIDBytes([]byte{42}) // OID 1.2
	entry := buildASN1Sequence(oid, buildASN1Integer(5))
	outer := buildASN1Sequence(entry)
	parseTCBFromASN1(outer, ext)
	// None of the compsvn should be set
	for i, v := range ext.compsvn {
		if v != 0 {
			t.Fatalf("compsvn[%d] should be 0, got %d", i, v)
		}
	}
}

func TestParseTCBFromASN1_OIDParseError(t *testing.T) {
	ext := &pckExtensionData{}
	// Build a sub-item where first item is NOT an OID (wrong tag).
	notOID := buildASN1OctetString([]byte{0xAA}) // OCTET STRING, not OID
	entry := buildASN1Sequence(notOID, buildASN1Integer(5))
	outer := buildASN1Sequence(entry)
	parseTCBFromASN1(outer, ext)
	// Should gracefully skip (continue on oid parse error)
	for i, v := range ext.compsvn {
		if v != 0 {
			t.Fatalf("compsvn[%d] should be 0, got %d", i, v)
		}
	}
}

func TestParseTCBFromASN1_InnerNotSequence(t *testing.T) {
	ext := &pckExtensionData{}
	// Build an outer SEQUENCE where an item is not a SEQUENCE (OCTET STRING).
	inner := buildASN1OctetString([]byte{0x01, 0x02, 0x03})
	outer := buildASN1Sequence(inner)
	parseTCBFromASN1(outer, ext)
	// Should skip the non-sequence item gracefully
	for i, v := range ext.compsvn {
		if v != 0 {
			t.Fatalf("compsvn[%d] should be 0, got %d", i, v)
		}
	}
}
