package kem

import (
	"fmt"

	"github.com/cloudflare/circl/kem/kyber/kyber1024"
	"github.com/jeremyhahn/go-libsignal/pkg/crypto/keyops"
	crypto "github.com/jeremyhahn/go-libsignal/pkg/util/crypto"
	"github.com/jeremyhahn/go-libsignal/pkg/util/crypto/secret"
)

// Compile-time interface assertion.
var _ keyops.Decapsulator = (*GuardedSecretKey)(nil)

var guardedKyber1024Scheme = kyber1024.Scheme()

// GuardedKyber1024 implements Kyber-1024 KEM operations with key material
// stored in locked memory. Generated secret keys and shared
// secrets are wrapped in GuardedSecretKey and GuardedSharedSecret types
// that use mlock'd, guard-page protected memory.
type GuardedKyber1024 struct{}

// NewGuardedKyber1024 returns a new GuardedKyber1024 instance.
func NewGuardedKyber1024() *GuardedKyber1024 {
	return &GuardedKyber1024{}
}

// Generate creates a new Kyber-1024 key pair with the secret key stored
// in locked memory.
func (g *GuardedKyber1024) Generate() (kp *GuardedKeyPair, err error) {
	defer func() {
		if r := recover(); r != nil {
			kp = nil
			err = &GuardedKeyAllocationError{Operation: "guarded kyber1024 key generation failed", Err: fmt.Errorf("%v", r)}
		}
	}()

	pkBytes, skBytes, genErr := kyber1024Generate(guardedKyber1024Scheme)
	if genErr != nil {
		return nil, genErr
	}

	// Move secret key bytes into guarded memory (zeroizes skBytes).
	guardedSK, allocErr := NewGuardedSecretKey(KeyTypeKyber1024, skBytes)
	if allocErr != nil {
		crypto.Zeroize(skBytes)
		return nil, &GuardedKeyAllocationError{Operation: "guarded kyber1024 key generation failed", Err: allocErr}
	}

	return &GuardedKeyPair{
		Public: NewPublicKey(KeyTypeKyber1024, pkBytes),
		Secret: guardedSK,
	}, nil
}

// Encapsulate generates a shared secret and ciphertext for the given public
// key. The shared secret is returned in a GuardedSharedSecret backed by
// locked memory.
func (g *GuardedKyber1024) Encapsulate(publicKey *PublicKey) (ss *GuardedSharedSecret, ct *Ciphertext, err error) {
	defer func() {
		if r := recover(); r != nil {
			ss = nil
			ct = nil
			err = &GuardedKeyAllocationError{Operation: "guarded kyber1024 encapsulation failed", Err: fmt.Errorf("%v", r)}
		}
	}()

	ctBytes, ssBytes, encapErr := kyber1024Encapsulate(guardedKyber1024Scheme, publicKey)
	if encapErr != nil {
		return nil, nil, encapErr
	}

	// Move shared secret into guarded memory (zeroizes ssBytes).
	guardedSS, allocErr := NewGuardedSharedSecretFromSlice(ssBytes)
	if allocErr != nil {
		crypto.Zeroize(ssBytes)
		return nil, nil, &GuardedKeyAllocationError{Operation: "guarded kyber1024 encapsulation failed", Err: allocErr}
	}

	return guardedSS, NewCiphertext(KeyTypeKyber1024, ctBytes), nil
}

// Decapsulate recovers the shared secret from the given ciphertext using the
// guarded secret key. The shared secret is returned in a GuardedSharedSecret
// backed by locked memory.
func (g *GuardedKyber1024) Decapsulate(secretKey *GuardedSecretKey, ciphertext *Ciphertext) (ss *GuardedSharedSecret, err error) {
	defer func() {
		if r := recover(); r != nil {
			ss = nil
			err = &GuardedKeyAllocationError{Operation: "guarded kyber1024 decapsulation failed", Err: fmt.Errorf("%v", r)}
		}
	}()

	if secretKey.IsDestroyed() {
		return nil, &GuardedKeyDestroyedError{}
	}

	ssBytes, decapErr := kyber1024Decapsulate(guardedKyber1024Scheme, secretKey, ciphertext)
	if decapErr != nil {
		return nil, decapErr
	}

	// Move shared secret into guarded memory (zeroizes ssBytes).
	guardedSS, allocErr := NewGuardedSharedSecretFromSlice(ssBytes)
	if allocErr != nil {
		crypto.Zeroize(ssBytes)
		return nil, &GuardedKeyAllocationError{Operation: "guarded kyber1024 decapsulation failed", Err: allocErr}
	}

	return guardedSS, nil
}

// Decapsulate recovers the shared secret from the given serialized ciphertext
// using the guarded secret key. Returns the shared secret in a guarded Secret32.
//
// Implements keyops.Decapsulator.
func (g *GuardedSecretKey) Decapsulate(ciphertext []byte) (ss *secret.Secret32, err error) {
	guardedSS, decapErr := g.DecapsulateGuarded(ciphertext)
	if decapErr != nil {
		return nil, decapErr
	}
	return guardedSS.Secret32(), nil
}

// DecapsulateGuarded performs decapsulation and returns the shared secret
// wrapped in a GuardedSharedSecret for callers that want the richer type.
func (g *GuardedSecretKey) DecapsulateGuarded(ciphertext []byte) (ss *GuardedSharedSecret, err error) {
	defer func() {
		if r := recover(); r != nil {
			ss = nil
			err = &GuardedKeyAllocationError{Operation: "guarded decapsulation failed", Err: fmt.Errorf("%v", r)}
		}
	}()

	if g.IsDestroyed() {
		return nil, &GuardedKeyDestroyedError{}
	}

	ct, deserErr := DeserializeCiphertext(ciphertext)
	if deserErr != nil {
		return nil, &DeserializeError{Err: deserErr}
	}

	switch g.keyType {
	case KeyTypeKyber1024:
		return NewGuardedKyber1024().Decapsulate(g, ct)
	default:
		return nil, &UnsupportedKeyTypeError{KeyType: g.keyType}
	}
}
